# Explicit EC parameter encodings

These public DER encodings were generated with the OpenSSL 3.0.7 tool used by
the pinned libdave reference, using `ecparam -name <curve> -param_enc explicit
-outform DER`. They identify trusted fields, coefficients, generators and
orders. Custom groups use these fixed parameters; P-256/P-384/P-521 use the
corresponding built-in BoringSSL groups.

The validator accepts absent and tested nonnegative cofactor encodings, and
the uncompressed, compressed and parity-correct hybrid forms of the trusted
generator. It also accepts tested seed variants and coefficients that reduce
to the trusted values modulo the field prime. BER length encodings are accepted
for the tested explicit fields without changing the field or group order. Point and signature validation remains required. Other equivalent
ASN.1 structures or parameter encodings may still differ from libdave.
