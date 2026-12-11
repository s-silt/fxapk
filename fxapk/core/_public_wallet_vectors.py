"""Pure, exact exclusion of previously catalogued public reference test vectors."""
from __future__ import annotations

from collections.abc import Mapping
import hashlib

# Non-exhaustive exact exclusions from pinned public test fixtures, not application evidence.
# https://raw.githubusercontent.com/trezor/python-mnemonic/b57a5ad77a981e743f4167ab2f7927a55c1e82a8/vectors.json
# https://raw.githubusercontent.com/bitcoin/bitcoin/aa38c399a16365a2728a9879f65f8eb63674d3a9/src/test/data/key_io_valid.json
# https://raw.githubusercontent.com/ethereum/tests/c67e485ff8b5be9abc8ad15345ec21aa22e290d9/KeyStoreTests/basic_tests.json
PUBLIC_TEST_VECTOR_FINGERPRINTS = {
    "mnemonic": frozenset({
        "0f388b04e512d7a0eda5889c96ff034cf63499b73898965a8e187e3a8a25d198",
        "15f41342748aa6c0718a6f4fa4e153acf61aa4dc073a6e77347fa2e4ef639162",
        "1d14146753851c8c12fd03a73867a816f4e2bf02cfd1173602bcc16ca9a36bc4",
        "1eec0d28a89ced3cf120fd53a262344dc0bd98ff7c6a319ab82851cad97ec0a1",
        "29aedb051d65bcc80e3379acb13afb2a0807f5f4bbb346a9846c056720e0a7cd",
        "2b6a2c0d2abf2d32053b34b42e59b1be84bfda17055e17b33090be6d2fc677b9",
        "30452ba5605dd25289bc2ae7b1883a53b1cece62e2331fa105b88c9682dd37c7",
        "341c225b06c91708aa82ab8389075a8227fda76fb2b9cae2d445e36ca8c44da1",
        "3a64bcd9cea43c0aba67ba0bf2ddff8137a492bccbc672107fcbf7381086f698",
        "3b1c5e02107409ea60548d8d8f686fd8d722791f3618deb1f9eb1e9f5c02cd35",
        "3c0949435a7e4277fac2fbe27975cdd9f5b5abf94d282112eaf4cebbb8560984",
        "438c9864d37dba8d23ea9d651ce5b35f17a047429b9f3cca259cac92391d7c5c",
        "54646984c16b76ec6bc62887ac731f42b6f39302265014e7a7a0bc938c8c39b2",
        "662c451cc5886e1d6f185f418b815a175bfd197536556607272b36fdefa8c969",
        "69be79ef3c28f55d7cb84db2dd3c18dfff45eeefebd09b8c5f7f3489b8ba09ac",
        "6d828debd306e21a02511899832f7ee5591de0693b2f2bd78967fb1e09bafdbb",
        "867f9f5929a7201c1116579e17be6ce501f8a8c5a8d0d1ac7173d72ae78fd945",
        "9c749d9209870ceb138ad0ca924683865a871cf83cf16235242e31083cf32c10",
        "a5fe1cb4158ffd2a27ae93b5ac617903504c3ec9d8f6ac9737ecc207cb460e72",
        "b12ee277a669b18fb7c5d9d3642c9298ce06f0814a4166a6396ad9cb2eccc914",
        "b1bff22ae077ce1ae482e4dcb01c144ff8a44e97fbb3f3a5f62567f4ac19da7c",
        "b2a81e9b027c57fe3ac4f4258049c782464d5871d39ff2bbd6e6b148d2326bf5",
        "b2e71100d10bee74156b69806498a2e3d90e432160c2e266465ba669a220d50b",
        "b8ae5c99142647d1043595539d615197ee7dad5e7c031d5447e78c69e62ba01f",
        "c1db187b992c8ddddbe9dfab0e88542e9af36e1816c0d4c70353cd1175159bd9",
        "c557eec878dfd852ba3f88087c4f350f09c55537ab5e549c3cd14320ec3cef38",
        "cc95a8a1b5e9bf130a4468b1b4857b6a7fc64979970a06b806cb879460d15348",
        "d6da54d12db9eac818868b841c1c9cc7c39f5294c8620ad24b7715b7820febc0",
        "e770e8aa42a869cf269a5bda331f706a08e02a6223ffbd28d71580e2101e02a4",
        "e96bfc1d78867126dadff72e64807301e9bb837bcf329c86976647e529520528",
        "ecb0e7ba498c5920991f0b3483e91f7abafa9ecc6bd82a9a51494589592b1a8f",
        "f1f48e4944d0d5abaa47797703fced8a62901a4715c8aaf3065821003839827a",
        "f693473f9f62c355c85d17029f629ce25d171e49de9428c0545848b5f22c2053",
    }),
    "wif": frozenset({
        "4ed47e523bec50e0ad164e04d53ff262ac258f42a9f2d28de5cd5c3af1202d10",
        "a67b34cf35f7e9f53aa82cd673316aeec07a6d02c8b3e6cebf9f171336a2442a",
        "f47201c30dfa7d364aee376fc4a4f6bb7f4f236699be93cb08832c3c805b24f4",
        "ff53042cc099e0f4bb648a0b5968c61fb35b4b3b142df0e7c0a05974ce75e144",
    }),
    "evm_privkey": frozenset({
        "4b1827919f0f4036e1b22033cb40711bc3e72df2083f63af64ad0aae443ba8ef",
        "58badd9b455145b487ad24c7f259cc437cc4ffd0784716845249321fb5961cfc",
        "749f1a97ff6cd00ea46ccb3a47bb123283fe56c8fa324bea295d928f558161df",
        "d8ae63bf4305a657e249f10e90c3429d8fb6ad98b5b6cd42f4ff45cc4206ca09",
    }),
}


def is_public_test_vector(kind: str, value: str, *,
                          catalog: Mapping[str, frozenset[str]] | None = None) -> bool:
    """Check a supplied string against known public fixture digests; return no value material."""
    if catalog is None:
        catalog = PUBLIC_TEST_VECTOR_FINGERPRINTS
    if kind == "mnemonic":
        canonical = " ".join(value.lower().split())
    elif kind == "evm_privkey":
        canonical = value.lower().removeprefix("0x")
    else:
        canonical = value
    digest = hashlib.sha256(canonical.encode("utf-8")).hexdigest()
    return digest in catalog.get(kind, frozenset())


def catalogue_rule_bytes() -> bytes:
    """Canonical type-separated exclusions that also feed the report ruleset digest."""
    return "".join(
        f"{kind}:{fingerprint}\n"
        for kind, group in sorted(PUBLIC_TEST_VECTOR_FINGERPRINTS.items())
        for fingerprint in sorted(group)
    ).encode("ascii")
