#![deny(unsafe_op_in_unsafe_fn, clippy::undocumented_unsafe_blocks)]

use rsdave_boringssl::Aes128Gcm8;
use std::{
    alloc::{GlobalAlloc, Layout, System},
    cell::Cell,
};

struct CountingAllocator;
thread_local! {
    static COUNTS: Cell<Option<(usize, usize)>> = const { Cell::new(None) };
}

#[global_allocator]
static ALLOCATOR: CountingAllocator = CountingAllocator;

// SAFETY: Every operation forwards its original pointer, layout and size to System.
unsafe impl GlobalAlloc for CountingAllocator {
    unsafe fn alloc(&self, layout: Layout) -> *mut u8 {
        COUNTS.with(|counts| {
            if let Some((allocations, reallocations)) = counts.get() {
                counts.set(Some((allocations + 1, reallocations)));
            }
        });
        // SAFETY: The caller supplies a valid allocation layout.
        unsafe { System.alloc(layout) }
    }

    unsafe fn dealloc(&self, pointer: *mut u8, layout: Layout) {
        // SAFETY: The caller supplies a live System allocation and its layout.
        unsafe { System.dealloc(pointer, layout) }
    }

    unsafe fn realloc(&self, pointer: *mut u8, layout: Layout, size: usize) -> *mut u8 {
        COUNTS.with(|counts| {
            if let Some((allocations, reallocations)) = counts.get() {
                counts.set(Some((allocations, reallocations + 1)));
            }
        });
        // SAFETY: The caller supplies a live System allocation and valid new size.
        unsafe { System.realloc(pointer, layout, size) }
    }
}

fn measured<T>(operation: impl FnOnce() -> T) -> (T, (usize, usize)) {
    COUNTS.with(|counts| counts.set(Some((0, 0))));
    let result = operation();
    let counts = COUNTS.with(|counts| counts.replace(None).unwrap());
    (result, counts)
}

struct Pieces<'a> {
    bytes: std::slice::Iter<'a, u8>,
    hint: u8,
}

impl<'a> Iterator for Pieces<'a> {
    type Item = &'a [u8];
    fn next(&mut self) -> Option<Self::Item> {
        self.bytes.next().map(std::slice::from_ref)
    }
    fn size_hint(&self) -> (usize, Option<usize>) {
        match self.hint {
            0 => self.bytes.size_hint(),
            1 => (0, None),
            2 => (self.bytes.len(), None),
            _ => (0, Some(usize::MAX)),
        }
    }
}

#[test]
fn descriptor_spill_allocations_and_iterator_hints_preserve_crypto() {
    let cipher = Aes128Gcm8::new(&[7; 16]).unwrap();
    let nonce = [3; 12];
    let prefix = b"retained prefix";
    for length in [0, 1, 8, 9, 16, 64, 1024] {
        let input: Vec<_> = (0..length).map(|i| i as u8).collect();
        let expected = cipher.seal_combined(&nonce, b"AAD", &input).unwrap();
        let (ciphertext, tag) = expected.split_at(length);
        let mut encrypted = Vec::with_capacity(prefix.len() + length);
        let mut plain = Vec::with_capacity(prefix.len() + length);
        // Native context initialization and output capacity are outside counting.
        cipher
            .seal_vectored_append(&nonce, b"AAD", input.chunks(1), &mut encrypted)
            .unwrap();
        cipher
            .open_vectored_append(&nonce, b"AAD", ciphertext.chunks(1), tag, &mut plain)
            .unwrap();
        for hint in 0..4 {
            encrypted.clear();
            encrypted.extend_from_slice(prefix);
            plain.clear();
            plain.extend_from_slice(prefix);
            let (actual_tag, seal_counts) = measured(|| {
                cipher.seal_vectored_append(
                    &nonce,
                    b"AAD",
                    Pieces {
                        bytes: input.iter(),
                        hint,
                    },
                    &mut encrypted,
                )
            });
            let (opened, open_counts) = measured(|| {
                cipher.open_vectored_append(
                    &nonce,
                    b"AAD",
                    Pieces {
                        bytes: ciphertext.iter(),
                        hint,
                    },
                    tag,
                    &mut plain,
                )
            });
            assert_eq!(actual_tag.unwrap().as_slice(), tag);
            opened.unwrap();
            assert_eq!(&encrypted[..prefix.len()], prefix);
            assert_eq!(&encrypted[prefix.len()..], ciphertext);
            assert_eq!(&plain[..prefix.len()], prefix);
            assert_eq!(&plain[prefix.len()..], input);
            if hint == 0 || hint == 2 {
                println!("pieces={length} hint={hint} seal={seal_counts:?} open={open_counts:?}");
                let expected = (usize::from(length > 8), 0);
                assert_eq!(seal_counts, expected);
                assert_eq!(open_counts, expected);
            }
            plain.truncate(prefix.len());
            let mut bad = tag.to_vec();
            bad[0] ^= 1;
            assert!(
                cipher
                    .open_vectored_append(
                        &nonce,
                        b"AAD",
                        Pieces {
                            bytes: ciphertext.iter(),
                            hint
                        },
                        &bad,
                        &mut plain
                    )
                    .is_err()
            );
            assert_eq!(plain, prefix);
            assert!(
                cipher
                    .open_vectored_append(
                        &nonce,
                        b"AAD",
                        Pieces {
                            bytes: ciphertext.iter(),
                            hint
                        },
                        &tag[..7],
                        &mut plain
                    )
                    .is_err()
            );
            assert_eq!(plain, prefix);
        }
    }
}

#[test]
fn empty_pieces_do_not_allocate_descriptors() {
    let cipher = Aes128Gcm8::new(&[7; 16]).unwrap();
    let nonce = [3; 12];
    let data = b"one span";
    let mut output = Vec::with_capacity(data.len());
    let pieces = std::iter::repeat_n(&[][..], 1024).chain(std::iter::once(&data[..]));
    let (tag, counts) =
        measured(|| cipher.seal_vectored_append(&nonce, b"aad", pieces, &mut output));
    assert_eq!(counts, (0, 0));
    let tag = tag.unwrap();
    let mut plain = Vec::with_capacity(data.len());
    let pieces = std::iter::once(output.as_slice()).chain(std::iter::repeat_n(&[][..], 1024));
    let (result, counts) =
        measured(|| cipher.open_vectored_append(&nonce, b"aad", pieces, &tag, &mut plain));
    result.unwrap();
    assert_eq!(counts, (0, 0));
    assert_eq!(plain, data);
}
