"""Property tests for bounded offline config decoding."""

from __future__ import annotations

import base64
import json

import pytest

from fxapk.config.decode import DecodeResult, decode_config_blob
from fxapk.config.models import DecodeBudget

def test_terminal_decoding_fails_before_unbudgeted_hash_and_scans() -> None:
    raw = b'{"url":"https://evidence.example/path"}'
    assert decode_config_blob(raw).decoded
    result = decode_config_blob(raw, budget=DecodeBudget(max_work_bytes=2 * len(raw)))
    assert not result.decoded
    assert result.rejection_reason == "budget_exhausted"


def test_inflate_counts_both_input_and_output_before_returning_data() -> None:
    import zlib

    from fxapk.config.decode import _inflate_bounded_tracked

    raw = b"synthetic evidence" * 20
    packed = zlib.compress(raw)
    output, used, state = _inflate_bounded_tracked(
        packed, wbits=15, max_bytes=len(raw), max_work=len(packed) + len(raw) - 1,
    )
    assert output is None and state == "work_exhausted"
    assert max(len(packed), len(raw)) < used <= len(packed) + len(raw) - 1
    output, used, state = _inflate_bounded_tracked(
        packed, wbits=15, max_bytes=len(raw), max_work=len(packed) + len(raw),
    )
    assert output is None and state == "work_exhausted"
    output, used, state = _inflate_bounded_tracked(
        packed, wbits=15, max_bytes=len(raw), max_work=len(packed) + 3 * len(raw) - 1,
    )
    assert output is None and state == "work_exhausted"
    output, used, state = _inflate_bounded_tracked(
        packed, wbits=15, max_bytes=len(raw), max_work=len(packed) + 3 * len(raw),
    )
    assert output == raw and state == "ok" and used == len(packed) + 3 * len(raw)


def test_hex_traversal_is_reserved_before_production_backend(monkeypatch: pytest.MonkeyPatch) -> None:
    from fxapk.config import decode

    def unexpected(*args, **kwargs):
        pytest.fail("hex conversion crossed the work budget")

    monkeypatch.setattr(decode, "_decode_strict_hex", unexpected)
    raw = b"ab" * 17  # Hex but not a full group of Base64 quartets.
    result = decode_config_blob(raw, budget=DecodeBudget(max_work_bytes=8 * len(raw) + 1))
    assert not result.decoded and result.rejection_reason == "budget_exhausted"


def test_terminal_patterns_are_reserved_before_scan(monkeypatch: pytest.MonkeyPatch) -> None:
    from fxapk.config import decode

    def unexpected(_text):
        pytest.fail("terminal endpoint patterns crossed the work budget")

    monkeypatch.setattr(decode, "_extract_endpoints", unexpected)
    raw = b'{"url":"https://fixture.example/"}'
    result = decode_config_blob(raw, budget=DecodeBudget(max_work_bytes=7 * len(raw)))
    assert not result.decoded and result.rejection_reason == "budget_exhausted"


def test_large_json_prefix_scan_stays_behind_budget(monkeypatch: pytest.MonkeyPatch) -> None:
    from fxapk.config import decode

    def unexpected_prefix(_text):
        pytest.fail("JSON prefix inspection crossed the work budget")

    monkeypatch.setattr(decode, "_starts_with_json", unexpected_prefix)
    raw = b" " * 270_000 + b"{}"
    result = decode_config_blob(raw, budget=DecodeBudget(max_work_bytes=3 * len(raw)))
    assert not result.decoded and result.rejection_reason == "budget_exhausted"


def test_unframed_deflate_needs_an_explicit_caller_declaration() -> None:
    import zlib

    raw = b'{"url":"https://fixture.example/"}'
    encoder = zlib.compressobj(wbits=-15)
    data = encoder.compress(raw) + encoder.flush()
    assert not decode_config_blob(data).decoded
    result = decode_config_blob(data, raw_deflate=True)
    assert result.decoded and result.decode_chain[0] == "raw-deflate"
    assert "fixture.example" in result.domains


def test_explicit_deflate_keeps_raw_recipe_gate_at_first_unwrapped_node() -> None:
    import zlib

    pytest.importorskip("cryptography")
    from cryptography.hazmat.primitives.ciphers.aead import AESGCM

    from fxapk.core.appcrypto import CryptoRecipe

    def pack(data: bytes) -> bytes:
        encoder = zlib.compressobj(wbits=-15)
        return encoder.compress(data) + encoder.flush()

    iv = b"I" * 12
    pt = b'{"url":"https://fixture.example/"}'
    ct = AESGCM(b"A" * 16).encrypt(iv, pt, None)
    recipe = CryptoRecipe(key="A" * 16, mode="GCM", padding="NoPadding", iv_derive="fixed",
                          iv_value=iv.decode(), payload_encoding="raw")
    good = decode_config_blob(pack(ct), recipe=recipe, raw_deflate=True)
    assert good.decoded and good.decode_chain[:2] == ("raw-deflate", "aes")
    assert not decode_config_blob(pack(base64.b64encode(ct)), recipe=recipe, raw_deflate=True).decoded


def test_base64_reserves_encoded_and_decoded_work_before_backend(monkeypatch: pytest.MonkeyPatch) -> None:
    from fxapk.config import decode

    def unexpected(*args, **kwargs):
        pytest.fail("Base64 conversion exceeded work budget")

    monkeypatch.setattr(decode, "_b64", unexpected)
    tracker = decode._BudgetTracker(DecodeBudget(max_work_bytes=5))
    result = decode._decode_b64_tracked("YWI=", blob_cap=40, tracker=tracker, enforce_output_cap=True)
    assert result == (None, "work_exhausted")


@pytest.mark.parametrize("encoding", ["base64", "hex"])
def test_explicit_encoding_cannot_decrypt_non_text_as_raw(monkeypatch: pytest.MonkeyPatch, encoding: str) -> None:
    from fxapk.config import decode
    from fxapk.core.appcrypto import CryptoRecipe

    def unexpected_decrypt(*args, **kwargs):
        pytest.fail("invalid declared ciphertext encoding reached decryption")

    monkeypatch.setattr(decode, "decrypt_bytes", unexpected_decrypt)
    result = decode_config_blob(b"\xff" * 16, recipe=CryptoRecipe(key="0123456789abcdef", payload_encoding=encoding))
    assert not result.decoded


def test_recipe_validation_does_not_run_before_work_is_reserved(monkeypatch: pytest.MonkeyPatch) -> None:
    from fxapk.config import decode

    def unexpected_dedup(*args, **kwargs):
        pytest.fail("unbudgeted recipe reached normalization or deduplication")

    monkeypatch.setattr(decode, "_recipe_dedup_key", unexpected_dedup)
    result = decode_config_blob(b"\xff" * 16, recipes={"key": "A" * 32}, budget=DecodeBudget(max_work_bytes=64))
    assert not result.decoded and result.rejection_reason == "budget_exhausted"


@pytest.mark.parametrize("invalid", [float("inf"), float("nan"), "9" * 5000, 1 << 1000])
def test_invalid_recipe_numeric_metadata_is_rejected(invalid: object) -> None:
    from fxapk.core.appcrypto import CryptoRecipe

    recipe = {"key": "0123456789abcdef", "segment_size": invalid}
    assert CryptoRecipe.from_meta(recipe) is None
    assert not decode_config_blob(b"\xff" * 16, recipes=recipe).decoded


@pytest.mark.parametrize("agreed", [True, False])
def test_recipe_terminal_convergence_does_not_choose_arbitrary_attribution(
    monkeypatch: pytest.MonkeyPatch, agreed: bool,
) -> None:
    from fxapk.config import decode
    from fxapk.core.appcrypto import CryptoRecipe

    def synthetic_backend(ciphertext, recipe, timestamp):
        return b'{"result": "same"}' if agreed else json.dumps({"result": recipe.key[0]}).encode()

    monkeypatch.setattr(decode, "decrypt_bytes", synthetic_backend)
    recipes = [CryptoRecipe(key=letter * 16, mode="ECB", iv_derive="none", payload_encoding="raw") for letter in "AB"]
    result = decode_config_blob(b"\xff" * 32, recipes=recipes)
    assert not result.decoded
    assert result.rejection_reason == ("ambiguous_provenance" if agreed else "ambiguous_decode")


def test_competing_gcm_tag_rejection_keeps_the_authenticated_result() -> None:
    pytest.importorskip("cryptography")
    from cryptography.hazmat.primitives.ciphers.aead import AESGCM

    from fxapk.core.appcrypto import CryptoRecipe

    iv = b"I" * 12
    ct = AESGCM(b"A" * 16).encrypt(iv, b'{"url":"https://fixture.example/"}', None)
    rows = [CryptoRecipe(key=key * 16, mode="GCM", padding="NoPadding", iv_derive="fixed",
                         iv_value=iv.decode(), payload_encoding="raw") for key in ("A", "B")]
    result = decode_config_blob(ct, recipes=rows)
    assert result.decoded and "fixture.example" in result.domains
    assert result.transforms[0]["recipe_ref"] == "input.recipes[0]"


def test_unavailable_competing_backend_does_not_create_unique_attribution(monkeypatch: pytest.MonkeyPatch) -> None:
    pytest.importorskip("cryptography")
    from cryptography.hazmat.primitives.ciphers.aead import AESGCM

    from fxapk.core import appcrypto
    from fxapk.core.appcrypto import CryptoRecipe

    real_build = appcrypto._build_algorithm
    invoked = []

    def with_unavailable_des(algo, key):
        if algo == "3DES":
            invoked.append(algo)
            return None
        return real_build(algo, key)

    monkeypatch.setattr(appcrypto, "_build_algorithm", with_unavailable_des)
    iv = b"I" * 12
    ct = AESGCM(b"A" * 16).encrypt(iv, b'{"url":"https://fixture.example/"}', None)
    valid = CryptoRecipe(key="A" * 16, mode="GCM", padding="NoPadding", iv_derive="fixed",
                         iv_value=iv.decode(), payload_encoding="raw")
    other = CryptoRecipe(algo="3DES", key="B" * 24, mode="CFB", padding="NoPadding",
                         segment_size=64, iv_derive="fixed", iv_value="0" * 8, payload_encoding="raw")
    assert decode_config_blob(ct, recipes=[valid]).decoded
    result = decode_config_blob(ct, recipes=[valid, other])
    assert invoked and not result.decoded
    assert all("recipe_ref" not in transform for transform in result.transforms)


def test_equivalent_recipe_references_do_not_claim_unique_origin(monkeypatch: pytest.MonkeyPatch) -> None:
    from fxapk.config import decode
    from fxapk.core.appcrypto import CryptoRecipe

    count = 0

    def synthetic_backend(*args):
        nonlocal count
        count += 1
        return b'{"kind":"evidence"}'

    monkeypatch.setattr(decode, "decrypt_bytes", synthetic_backend)
    recipe = CryptoRecipe(key="A" * 16, mode="ECB", iv_derive="none", payload_encoding="raw")
    result = decode_config_blob(b"\xff" * 32, recipes=[recipe, recipe])
    assert result.decoded and count == 1
    (peeled, _) = result.transforms
    assert peeled["recipe_attribution"] == "non_unique" and len(peeled["recipe_refs"]) == 2
    assert "recipe_ref" not in peeled


def test_typed_recipe_conversion_preserves_uncertainty_and_uses_local_refs() -> None:
    pytest.importorskip("cryptography")
    from cryptography.hazmat.primitives.ciphers.aead import AESGCM

    from fxapk.core.appcrypto import CryptoRecipe, recipes_from_meta

    iv = b"I" * 12
    ct = AESGCM(b"A" * 16).encrypt(iv, b'{"fixture":"synthetic"}', None)
    row = {"key": "A" * 16, "algo": "AES", "mode": "GCM", "padding": "NoPadding",
           "iv_derive": "fixed", "iv_value": iv.decode(), "payload_encoding": "raw",
           "source_attribution_incomplete": True}
    recipe = CryptoRecipe.from_meta(row)
    assert recipe is not None
    single = decode_config_blob(ct, recipe=recipe)
    assert single.decoded and single.transforms[0]["source_attribution"] == "incomplete"
    assert "recipe_ref" not in single.transforms[0]
    assert single.transforms[0]["recipe_refs"] == ["input.recipe"]

    parsed = recipes_from_meta({"recipes": [{"key": ""}, row, row]})
    assert len(parsed) == 1
    multiple = decode_config_blob(ct, recipes=parsed)
    assert multiple.decoded and multiple.transforms[0]["recipe_refs"] == ["input.recipes[0]"]
    assert multiple.transforms[0]["source_attribution"] == "incomplete"
    capped = recipes_from_meta({"recipes": [row], "recipes_truncated": True})
    assert decode_config_blob(ct, recipes=capped).rejection_reason == "budget_exhausted"


@pytest.mark.parametrize("bad", [
    {"decode_eligible": False}, {"decode_eligible": None}, {"decode_eligible": "yes"}, {"decode_eligible": 1},
])
def test_ineligible_jvm_metadata_cannot_reach_backend(monkeypatch: pytest.MonkeyPatch, bad: dict) -> None:
    from fxapk.config import decode

    def unexpected_backend(*args):
        pytest.fail("ineligible Java/Kotlin metadata reached decryption")

    monkeypatch.setattr(decode, "decrypt_bytes", unexpected_backend)
    row = {"origin": "javax.crypto.Cipher", "key": "A" * 16, "mode": "ECB", "iv_derive": "none",
           "payload_encoding": "raw", "decode_eligible": True, "source_kind": "verified_jadx",
           "source": "fixture.java", "source_sha256": "a" * 64, "source_call_offset": 0,
           "source_call_offset_unit": "unicode_codepoint", **bad}
    assert not decode_config_blob(b"\xff" * 32, recipes=row).decoded


@pytest.mark.parametrize("invalid", [False, None, "yes", 1])
def test_explicit_bad_eligibility_is_not_legacy_default(monkeypatch: pytest.MonkeyPatch, invalid: object) -> None:
    from fxapk.config import decode

    def unexpected_backend(*args):
        pytest.fail("malformed eligibility reached decryption")

    monkeypatch.setattr(decode, "decrypt_bytes", unexpected_backend)
    row = {"key": "A" * 16, "mode": "ECB", "iv_derive": "none", "payload_encoding": "raw",
           "decode_eligible": invalid}
    assert not decode_config_blob(b"\xff" * 32, recipes=row).decoded


def test_nested_ineligible_envelope_cannot_supply_decoding_authority(monkeypatch: pytest.MonkeyPatch) -> None:
    from fxapk.config import decode
    from fxapk.core.appcrypto import recipes_from_meta

    def unexpected(*args, **kwargs):
        pytest.fail("child of an ineligible report reached decryption")

    monkeypatch.setattr(decode, "decrypt_bytes", unexpected)
    child = {"key": "A" * 16, "mode": "ECB", "iv_derive": "none", "payload_encoding": "raw"}
    report = {"decode_eligible": False, "recipes": [child]}
    assert not recipes_from_meta(report)
    assert not decode_config_blob(b"\xff" * 32, recipes=report).decoded


def test_typed_jvm_recipe_honors_decode_eligible_flag(monkeypatch: pytest.MonkeyPatch) -> None:
    from fxapk.config import decode
    from fxapk.core import appcrypto

    def unexpected(*args, **kwargs):
        pytest.fail("ineligible typed JVM recipe reached decryption")

    key = "A" * 16
    denied = appcrypto.CryptoRecipe(key=key, origin="javax.crypto.Cipher",
                                    mode="ECB", iv_derive="none", payload_encoding="raw",
                                    decode_eligible=False)
    allowed = appcrypto.CryptoRecipe(key=key, origin="javax.crypto.Cipher",
                                     mode="ECB", iv_derive="none", payload_encoding="raw",
                                     decode_eligible=True)
    ciphertext = b"\xff" * 32
    monkeypatch.setattr(decode, "decrypt_bytes", unexpected)
    monkeypatch.setattr(appcrypto, "_build_key", unexpected)
    assert not appcrypto.recipes_from_meta([denied])
    assert not decode_config_blob(ciphertext, recipes=[denied]).decoded
    assert not decode_config_blob(ciphertext, recipe=denied).decoded
    assert appcrypto.decrypt_bytes(ciphertext, denied, 0) is None
    assert [r.origin for r in appcrypto.recipes_from_meta([allowed])] == ["javax.crypto.Cipher"]


@pytest.mark.parametrize("length", [1, 66_000])
def test_declared_hex_keeps_legacy_ascii_byte_separators(length: int) -> None:
    import hashlib

    pytest.importorskip("cryptography")
    from cryptography.hazmat.primitives.ciphers.aead import AESGCM

    from fxapk.core.appcrypto import CryptoRecipe, decrypt_envelope

    iv = b"I" * 12
    text = b'{"url":"https://fixture.example/","pad":"' + b'x' * length + b'"}'
    ct = AESGCM(b"A" * 16).encrypt(iv, text, None)
    spaced = " \t".join(f"{byte:02x}" for byte in ct)
    row = CryptoRecipe(key="A" * 16, mode="GCM", padding="NoPadding", iv_derive="fixed",
                       iv_value=iv.decode(), payload_encoding="hex")
    assert decrypt_envelope(spaced, row, 0) == text.decode()
    result = decode_config_blob(spaced.encode(), recipe=row)
    assert result.decoded and result.transforms[0]["inputs"]["ciphertext_sha256"] == hashlib.sha256(ct).hexdigest()


def test_overlimit_competing_recipe_is_not_reported_as_a_completed_trial() -> None:
    pytest.importorskip("cryptography")
    from cryptography.hazmat.primitives.ciphers.aead import AESGCM

    from fxapk.core.appcrypto import recipes_from_meta

    iv = b"I" * 12
    raw = AESGCM(b"A" * 16).encrypt(iv, b'{"url":"https://fixture.example/"}', None)
    first = {"key": "A" * 16, "mode": "GCM", "padding": "NoPadding", "iv_derive": "fixed",
             "iv_value": iv.decode(), "payload_encoding": "raw"}
    competing = {**first, "key": "B" * 16, "source": "x" * 4096}
    for allowed in (True, False):
        report = {"recipes": [first, {**competing, "decode_eligible": allowed}]}
        for entry in (report, recipes_from_meta(report)):
            result = decode_config_blob(raw, recipes=entry)
            assert result.decoded is not allowed
            if allowed:
                assert result.rejection_reason == "budget_exhausted"


def test_empty_parsed_result_preserves_truncation() -> None:
    from fxapk.core.appcrypto import recipes_from_meta

    row = {"key": "A" * 16, "mode": "ECB", "iv_derive": "none", "payload_encoding": "raw"}
    report = {"recipes": [{"key": ""}], "recipes_truncated": True}
    raw = b'{"url":"https://fixture.example/"}'
    for recipes in (report, recipes_from_meta(report), recipes_from_meta({"recipes": [row]}, max_recipes=0)):
        decoded = decode_config_blob(raw, recipes=recipes)
        assert not decoded.decoded and decoded.rejection_reason == "budget_exhausted"


@pytest.mark.parametrize("length", [180_000, 200_000, 270_000, 1_048_576])
def test_folded_legacy_transport_is_eligible_above_text_gate(length: int) -> None:
    pytest.importorskip("cryptography")
    from cryptography.hazmat.primitives.ciphers import Cipher, algorithms

    from fxapk.core.appcrypto import CryptoRecipe, _import_cfb

    key, iv = b"A" * 16, b"I" * 16
    plain = b'{"url":"https://fixture.example/","body":"' + b"a" * length + b'"}'
    enc = Cipher(algorithms.AES(key), _import_cfb()(iv)).encryptor()
    folded = base64.encodebytes(enc.update(plain) + enc.finalize()).replace(b"\n", b"\r\n")
    assert (len(folded) > 262_144) == (length >= 200_000)
    recipe = CryptoRecipe(key=key.decode(), mode="CFB", padding="NoPadding", iv_derive="fixed",
                          iv_value=iv.decode(), payload_encoding="base64", origin="cryptojs")
    result = decode_config_blob(folded, recipe=recipe)
    assert result.decoded and "fixture.example" in result.domains
    assert result.transforms[0]["recipe_ref"] == "input.recipe"
    if length == 1_048_576:
        tight = decode_config_blob(folded, recipe=recipe, budget=DecodeBudget(max_work_bytes=4 * len(folded)))
        assert not tight.decoded and tight.rejection_reason == "budget_exhausted"


def test_large_legacy_decrypted_non_json_retains_endpoint() -> None:
    pytest.importorskip("cryptography")
    from cryptography.hazmat.primitives.ciphers import Cipher, algorithms

    from fxapk.core.appcrypto import CryptoRecipe, _import_cfb

    key, iv = b"A" * 16, b"I" * 16
    plain = b"fixture https://fixture.example/ " + b"a" * 280_000
    enc = Cipher(algorithms.AES(key), _import_cfb()(iv)).encryptor()
    ct = base64.b64encode(enc.update(plain) + enc.finalize())
    row = CryptoRecipe(key=key.decode(), mode="CFB", padding="NoPadding", iv_derive="fixed",
                       iv_value=iv.decode(), payload_encoding="base64", origin="cryptojs")
    result = decode_config_blob(ct, recipe=row)
    assert result.decoded and "fixture.example" in result.domains


def test_raw_ciphertext_is_not_a_string_transport() -> None:
    pytest.importorskip("cryptography")
    from cryptography.hazmat.primitives.ciphers.aead import AESGCM

    from fxapk.core.appcrypto import CryptoRecipe, decrypt_bytes, decrypt_envelope

    iv = b"I" * 12
    plain = b'{"fixture":"synthetic"}'
    ct = AESGCM(b"A" * 16).encrypt(iv, plain, None)
    row = CryptoRecipe(key="A" * 16, mode="GCM", padding="NoPadding", iv_derive="fixed",
                       iv_value=iv.decode(), payload_encoding="raw")
    assert decrypt_bytes(ct, row) == plain
    assert decrypt_envelope(base64.b64encode(ct).decode(), row, 0) is None


def test_readable_bytes_with_explicit_raw_gcm_are_not_plaintext_evidence() -> None:
    pytest.importorskip("cryptography")
    from fxapk.core.appcrypto import CryptoRecipe

    raw = b'{"url":"https://invalid-tag.example/path"}'
    assert decode_config_blob(raw).decoded
    recipe = CryptoRecipe(key="A" * 16, mode="GCM", padding="NoPadding", iv_derive="fixed",
                          iv_value="I" * 12, payload_encoding="raw")
    result = decode_config_blob(raw, recipe=recipe)
    assert not result.decoded and not result.domains and result.text is None
    recipe.key = "A" * 513
    rejected = decode_config_blob(raw, recipe=recipe)
    assert not rejected.decoded and rejected.rejection_reason == "invalid_authentication_recipe"


def test_alternate_gcm_key_cannot_satisfy_declared_input_authentication() -> None:
    pytest.importorskip("cryptography")
    from cryptography.hazmat.primitives.ciphers.aead import AESGCM

    from fxapk.core.appcrypto import CryptoRecipe

    iv = b"I" * 12
    raw = AESGCM(b"B" * 16).encrypt(iv, b'{"kind":"synthetic"}', None)
    declared = CryptoRecipe(key="A" * 16, mode="GCM", padding="NoPadding", iv_derive="fixed",
                            iv_value=iv.decode(), payload_encoding="raw")
    alternate = CryptoRecipe(key="B" * 16, mode="GCM", padding="NoPadding", iv_derive="fixed",
                             iv_value=iv.decode(), payload_encoding="raw")
    assert decode_config_blob(raw, recipes=[alternate]).decoded
    assert not decode_config_blob(raw, recipe=declared, recipes=[alternate]).decoded


def test_gcm_provenance_hash_requires_separate_work_budget(monkeypatch: pytest.MonkeyPatch) -> None:
    pytest.importorskip("cryptography")
    from cryptography.hazmat.primitives.ciphers.aead import AESGCM

    from fxapk.config import decode
    from fxapk.core.appcrypto import CryptoRecipe, decrypt_bytes

    iv = b"I" * 12
    plaintext = b'{"fixture":"synthetic"}'
    ciphertext = AESGCM(b"A" * 16).encrypt(iv, plaintext, None)
    recipe = CryptoRecipe(key="A" * 16, mode="GCM", padding="NoPadding", iv_derive="fixed",
                          iv_value=iv.decode(), payload_encoding="raw")
    validation_work = decode._recipe_validation_work(recipe)
    assert validation_work is not None
    work_before_hash = 6 * len(ciphertext) + validation_work
    assert decrypt_bytes(ciphertext, recipe) == plaintext
    decrypt_calls = []

    def tracked_decrypt(data, rec, timestamp):
        result = decrypt_bytes(data, rec, timestamp)
        decrypt_calls.append(result)
        return result

    def unexpected_hash(*args, **kwargs):
        pytest.fail("ciphertext provenance hash crossed the work budget")

    monkeypatch.setattr(decode, "decrypt_bytes", tracked_decrypt)
    monkeypatch.setattr(decode.hashlib, "sha256", unexpected_hash)
    tracker = decode._BudgetTracker(DecodeBudget(max_work_bytes=work_before_hash + len(ciphertext) - 1))
    nxt = []
    assert decode._expand_node(
        ciphertext, None, (), (), [(["fixture"], recipe)], None, tracker, nxt, raw_auth_required=True,
    )
    assert decrypt_calls == [plaintext] and not nxt

    decrypt_calls.clear()
    tracker = decode._BudgetTracker(DecodeBudget(max_work_bytes=work_before_hash - 1))
    assert decode._expand_node(
        ciphertext, None, (), (), [(["fixture"], recipe)], None, tracker, nxt, raw_auth_required=True,
    )
    assert not decrypt_calls and not nxt


def test_legacy_md5_iv_accepts_bounded_nonnumeric_timestamp() -> None:
    import hashlib

    pytest.importorskip("cryptography")
    from cryptography.hazmat.primitives.ciphers import Cipher, algorithms

    from fxapk.core.appcrypto import CryptoRecipe, _import_cfb

    key = "A" * 16
    timestamp = "fixture-ts:001"
    iv = hashlib.md5((key + timestamp).encode()).hexdigest()[:16].encode()
    enc = Cipher(algorithms.AES(key.encode()), _import_cfb()(iv)).encryptor()
    plain = b'{"url":"https://fixture.example/"}'
    ct = base64.b64encode(enc.update(plain) + enc.finalize())
    recipe = CryptoRecipe(key=key, mode="CFB", padding="NoPadding")
    result = decode_config_blob(ct, recipe=recipe, timestamp=timestamp)
    assert result.decoded and "fixture.example" in result.domains
    assert timestamp not in json.dumps(result.transforms)


@pytest.mark.parametrize(
    "raw",
    [b"a" * 262145, b"[" + b"0," * 4097 + b"0]",
     b" ".join(f"host{i}.example".encode() for i in range(513))],
    ids=("byte-budget", "json-item-budget", "host-budget"),
)
def test_terminal_inspection_limits_are_explicit(raw: bytes) -> None:
    result = decode_config_blob(raw)
    assert not result.decoded and not result.domains and not result.ips
    assert result.rejection_reason == "budget_exhausted"


def test_aes_does_not_allocate_full_plaintext_past_output_budget(monkeypatch: pytest.MonkeyPatch) -> None:
    from fxapk.config import decode
    from fxapk.core.appcrypto import CryptoRecipe

    def unexpected_backend(*args, **kwargs):
        pytest.fail("full-block plaintext would exceed output budget")

    monkeypatch.setattr(decode, "decrypt_bytes", unexpected_backend)
    recipe = CryptoRecipe(key="A" * 16, mode="ECB", iv_derive="none", payload_encoding="raw")
    result = decode_config_blob(b"\xff" * 32, recipe=recipe, budget=DecodeBudget(max_output_bytes=24))
    assert not result.decoded


def test_non_block_aligned_pkcs7_ciphertext_cannot_extract_endpoints() -> None:
    pytest.importorskip("cryptography")
    from cryptography.hazmat.primitives.ciphers import Cipher, algorithms

    from fxapk.core.appcrypto import CryptoRecipe, _import_cfb

    key, iv = b"K" * 16, b"I" * 16
    plain = b'{"url":"https://synthetic.example/"}' + b"\x01"
    assert len(plain) % 16 != 0
    encryptor = Cipher(algorithms.AES(key), _import_cfb()(iv)).encryptor()
    encrypted = encryptor.update(plain) + encryptor.finalize()
    recipe = CryptoRecipe(key=key.decode(), mode="CFB", padding="Pkcs7", iv_derive="fixed",
                          iv_value=iv.decode(), payload_encoding="raw")
    result = decode_config_blob(encrypted, recipe=recipe)
    assert not result.decoded and not result.domains


hypothesis = pytest.importorskip("hypothesis")
st = pytest.importorskip("hypothesis.strategies")

_SMALL_BUDGET = DecodeBudget(
    max_blob_bytes=256,
    max_depth=3,
    max_frontier=8,
    max_branches_per_node=4,
    max_total_branches=16,
    max_nodes_visited=16,
    max_work_bytes=4096,
    max_output_bytes=4096,
    max_recipes=0,
)

_ALLOWED_REJECTION_REASONS = frozenset(
    {
        None,
        "empty_or_invalid_input",
        "input_over_cap",
        "budget_exhausted",
        "ambiguous_decode",
    }
)


@hypothesis.settings(max_examples=40, deadline=None)
@hypothesis.given(raw=st.binary(min_size=0, max_size=128))
def test_decode_config_blob_is_deterministic(raw: bytes) -> None:
    first = decode_config_blob(raw, budget=_SMALL_BUDGET)
    second = decode_config_blob(raw, budget=_SMALL_BUDGET)

    assert first == second


@hypothesis.settings(max_examples=50, deadline=None)
@hypothesis.given(
    raw=st.binary(min_size=0, max_size=256),
    max_depth=st.integers(min_value=0, max_value=3),
)
def test_decode_config_blob_bounded_no_crash_and_finite_result(
    raw: bytes,
    max_depth: int,
) -> None:
    budget = DecodeBudget(
        max_blob_bytes=256,
        max_depth=max_depth,
        max_frontier=8,
        max_branches_per_node=4,
        max_total_branches=16,
        max_nodes_visited=16,
        max_work_bytes=4096,
        max_output_bytes=4096,
        max_recipes=0,
    )

    result = decode_config_blob(raw, budget=budget)

    assert isinstance(result, DecodeResult)
    assert isinstance(result.decoded, bool)
    assert isinstance(result.decode_chain, tuple)
    assert all(isinstance(step, str) for step in result.decode_chain)
    assert len(result.decode_chain) <= max_depth + 1
    assert isinstance(result.domains, tuple)
    assert isinstance(result.ips, tuple)
    assert isinstance(result.fields, list)
    assert isinstance(result.transforms, list)

    if result.decoded:
        assert isinstance(result.text, str)
        assert result.rejection_reason is None
        assert len(result.decode_chain) >= 1
        assert result.decode_chain[-1] in {"json", "text"}
    else:
        assert result.text is None
        assert result.domains == ()
        assert result.ips == ()
        assert result.fields == []
        assert result.rejection_reason in _ALLOWED_REJECTION_REASONS

    if not raw:
        assert result.decoded is False
        assert result.rejection_reason == "empty_or_invalid_input"


@hypothesis.settings(max_examples=40, deadline=None)
@hypothesis.given(
    token=st.text(
        alphabet="abcdefghijklmnopqrstuvwxyz0123456789",
        min_size=1,
        max_size=24,
    )
)
def test_decode_config_blob_enforces_budget_and_output_caps(token: str) -> None:
    inner_text = json.dumps({"k": token}, separators=(",", ":"))
    inner_bytes = inner_text.encode("ascii")
    wrapped = base64.b64encode(inner_bytes)

    over_blob = decode_config_blob(
        wrapped,
        budget=DecodeBudget(max_blob_bytes=len(wrapped) - 1),
    )
    assert over_blob.decoded is False
    assert over_blob.text is None
    assert over_blob.rejection_reason == "input_over_cap"

    over_work = decode_config_blob(
        wrapped,
        budget=DecodeBudget(
            max_blob_bytes=len(wrapped),
            max_work_bytes=len(wrapped) - 1,
        ),
    )
    assert over_work.decoded is False
    assert over_work.text is None
    assert over_work.rejection_reason == "budget_exhausted"

    depth_capped = decode_config_blob(wrapped, budget=DecodeBudget(max_depth=0))
    assert depth_capped.decoded is False
    assert depth_capped.text is None
    assert depth_capped.rejection_reason == "budget_exhausted"

    output_capped = decode_config_blob(
        wrapped,
        budget=DecodeBudget(max_depth=1, max_output_bytes=len(inner_bytes) - 1),
    )
    assert output_capped.decoded is False
    assert output_capped.text is None
    assert output_capped.rejection_reason == "budget_exhausted"

    exact_output = decode_config_blob(
        wrapped,
        budget=DecodeBudget(max_depth=1, max_output_bytes=len(inner_bytes)),
    )
    assert exact_output.decoded is True
    assert exact_output.text == inner_text
    assert exact_output.decode_chain == ("base64", "json")
    assert exact_output.rejection_reason is None
