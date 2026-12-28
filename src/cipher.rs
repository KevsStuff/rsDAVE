use crate::Error;
use rsdave_boringssl::Aes128Gcm8;

pub(crate) struct Cipher(Aes128Gcm8);

pub(crate) struct Payload<'a> {
    pub msg: &'a [u8],
    pub aad: &'a [u8],
}

impl Cipher {
    pub fn new(key: &[u8; 16]) -> Result<Self, Error> {
        Aes128Gcm8::new(key)
            .map(Self)
            .map_err(|_| Error::Authentication)
    }

    pub fn encrypt_uninit(
        &self,
        nonce: [u8; 12],
        input: &[u8],
        output: &mut [std::mem::MaybeUninit<u8>],
    ) -> Result<[u8; 8], Error> {
        self.0
            .seal_uninit(&nonce, &[], input, output)
            .map_err(|_| Error::Authentication)
    }

    #[cfg(test)]
    pub fn encrypt(
        &self,
        nonce: [u8; 12],
        aad: &[u8],
        input: &[u8],
        output: &mut [u8],
    ) -> Result<[u8; 8], Error> {
        self.0
            .seal(&nonce, aad, input, output)
            .map_err(|_| Error::Authentication)
    }

    #[inline]
    pub fn encrypt_append(
        &self,
        nonce: [u8; 12],
        aad: &[u8],
        input: &[u8],
        output: &mut Vec<u8>,
    ) -> Result<[u8; 8], Error> {
        self.0
            .seal_append(&nonce, aad, input, output)
            .map_err(|_| Error::Authentication)
    }

    pub fn encrypt_vectored_append<'a>(
        &self,
        nonce: [u8; 12],
        aad: &[u8],
        inputs: impl IntoIterator<Item = &'a [u8]>,
        output: &mut Vec<u8>,
    ) -> Result<[u8; 8], Error> {
        self.0
            .seal_vectored_append(&nonce, aad, inputs, output)
            .map_err(|_| Error::Authentication)
    }

    pub fn decrypt_vectored_append<'a>(
        &self,
        nonce: [u8; 12],
        aad: &[u8],
        inputs: impl IntoIterator<Item = &'a [u8]>,
        tag: &[u8],
        output: &mut Vec<u8>,
    ) -> Result<(), Error> {
        self.0
            .open_vectored_append(&nonce, aad, inputs, tag, output)
            .map_err(|_| Error::Authentication)
    }

    #[inline]
    pub fn decrypt_append(
        &self,
        nonce: [u8; 12],
        frame: Payload<'_>,
        tag: &[u8],
        output: &mut Vec<u8>,
    ) -> Result<(), Error> {
        self.0
            .open_append(&nonce, frame.aad, frame.msg, tag, output)
            .map_err(|_| Error::Authentication)
    }

    #[cfg(test)]
    pub fn decrypt(
        &self,
        nonce: [u8; 12],
        frame: Payload<'_>,
        tag: &[u8],
        output: &mut [u8],
    ) -> Result<(), Error> {
        self.0
            .open(&nonce, frame.aad, frame.msg, tag, output)
            .map_err(|_| Error::Authentication)
    }
}

#[cfg(test)]
#[path = "../tests/unit/cipher.rs"]
mod tests;
