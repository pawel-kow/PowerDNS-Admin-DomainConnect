import gzip
import json
import pytest
import re
from base64 import b64encode, urlsafe_b64decode

from powerdnsadmin.lib.dc_utils import encode_apply_state, decode_apply_state


@pytest.fixture(autouse=True)
def app_context(app):
    """Token signing reads DC_APPLY_STATE_HMAC_KEY from the current app."""
    with app.app_context():
        yield


TEMPLATE = {
    "providerId": "exampleProvider",
    "serviceId": "exampleService",
    "records": [{"type": "A", "host": "@", "pointsTo": "1.2.3.4", "ttl": 3600}],
}

APPLY_RESULT = [
    [],                                          # deleted records
    [],                                          # unchanged records
    [{"type": "A", "host": "@", "pointsTo": "1.2.3.4", "ttl": 3600}],  # added records
]


def _roundtrip(**kwargs):
    token = encode_apply_state(**kwargs)
    return decode_apply_state(token)


def _base_kwargs(**overrides):
    base = dict(
        template=TEMPLATE,
        zone_records=[],
        domain="example.com",
        host="www",
        group_ids=["g1", "g2"],
        params={"ip": ["1.2.3.4"], "host": ["www"]},
        ignore_signature=True,
        multi_aware=True,
        dc_apply_result=APPLY_RESULT,
    )
    base.update(overrides)
    return base


class TestEncodeApplyState:
    def test_returns_string(self):
        token = encode_apply_state(**_base_kwargs())
        assert isinstance(token, str)

    def test_token_is_unpadded_url_safe_base64(self):
        token = encode_apply_state(**_base_kwargs())
        assert re.fullmatch(r'[A-Za-z0-9_-]+', token)
        # Should not raise
        _token_bytes(token)

    def test_token_compresses_with_gzip(self):
        token = encode_apply_state(**_base_kwargs())
        compressed = _token_bytes(token)
        # Should not raise
        raw = gzip.decompress(compressed)
        payload = json.loads(raw)
        assert "template" in payload

    def test_identical_inputs_differ_only_in_timestamp(self):
        first = _roundtrip(**_base_kwargs())
        second = _roundtrip(**_base_kwargs())
        assert first.pop("saved_at")
        assert second.pop("saved_at")
        assert first == second


class TestDecodeApplyState:
    def test_roundtrip_template(self):
        payload = _roundtrip(**_base_kwargs())
        assert payload["template"] == TEMPLATE

    def test_roundtrip_domain(self):
        payload = _roundtrip(**_base_kwargs())
        assert payload["domain"] == "example.com"

    def test_roundtrip_host(self):
        payload = _roundtrip(**_base_kwargs())
        assert payload["host"] == "www"

    def test_roundtrip_zone_records(self):
        payload = _roundtrip(**_base_kwargs())
        assert payload["zone_records"] == []

    def test_roundtrip_group_ids(self):
        payload = _roundtrip(**_base_kwargs())
        assert payload["group_ids"] == ["g1", "g2"]

    def test_roundtrip_params_plain_dict(self):
        payload = _roundtrip(**_base_kwargs())
        assert payload["params"] == {"ip": ["1.2.3.4"], "host": ["www"]}

    def test_params_underscore_keys_preserved(self):
        """encode_apply_state does not filter keys — filtering is the caller's job."""
        params_with_internal = {"ip": ["1.2.3.4"], "_csrf_token": ["tok"], "_template": ["t"]}
        payload = _roundtrip(**_base_kwargs(params=params_with_internal))
        assert "_csrf_token" in payload["params"]
        assert "_template" in payload["params"]

    def test_roundtrip_ignore_signature(self):
        payload = _roundtrip(**_base_kwargs())
        assert payload["ignore_signature"] is True

    def test_roundtrip_multi_aware(self):
        payload = _roundtrip(**_base_kwargs())
        assert payload["multi_aware"] is True

    def test_roundtrip_dc_apply_result(self):
        payload = _roundtrip(**_base_kwargs())
        assert payload["dc_apply_result"] == APPLY_RESULT

    def test_roundtrip_werkzeug_multidict(self):
        """params coming from a Werkzeug ImmutableMultiDict are serialised correctly."""
        try:
            from werkzeug.datastructures import ImmutableMultiDict
            params = ImmutableMultiDict([("ip", "1.2.3.4"), ("host", "www")])
        except ImportError:
            pytest.skip("werkzeug not available")
        payload = _roundtrip(**_base_kwargs(params=params))
        # to_dict(flat=False) gives lists
        assert payload["params"]["ip"] == ["1.2.3.4"]
        assert payload["params"]["host"] == ["www"]

    def test_empty_group_ids(self):
        payload = _roundtrip(**_base_kwargs(group_ids=[]))
        assert payload["group_ids"] == []

    def test_empty_apply_result(self):
        payload = _roundtrip(**_base_kwargs(dc_apply_result=[[], [], []]))
        assert payload["dc_apply_result"] == [[], [], []]

    def test_unicode_in_domain(self):
        payload = _roundtrip(**_base_kwargs(domain="münchen.example.com"))
        assert payload["domain"] == "münchen.example.com"

    def test_large_template(self):
        large_records = [{"type": "A", "host": f"host{i}", "pointsTo": "1.2.3.4", "ttl": 60}
                         for i in range(500)]
        large_template = {**TEMPLATE, "records": large_records}
        payload = _roundtrip(**_base_kwargs(template=large_template))
        assert len(payload["template"]["records"]) == 500

    def test_invalid_token_raises(self):
        with pytest.raises(Exception):
            decode_apply_state("not-valid-base64!!!")

    def test_corrupted_token_raises(self):
        token = encode_apply_state(**_base_kwargs())
        # Flip a few bytes after decoding to corrupt the gzip stream
        data = bytearray(_token_bytes(token))
        data[10] ^= 0xFF
        bad_token = b64encode(bytes(data)).decode("ascii")
        with pytest.raises(Exception):
            decode_apply_state(bad_token)

    def test_truncated_token_raises(self):
        token = encode_apply_state(**_base_kwargs())
        with pytest.raises(Exception):
            decode_apply_state(token[:len(token) // 2])


def _token_bytes(token):
    return urlsafe_b64decode(token + '=' * (-len(token) % 4))


def _legacy_token(**overrides):
    """A token in the standard base64 format of earlier versions."""
    for _ in range(50):
        data = _token_bytes(encode_apply_state(**_base_kwargs(**overrides)))
        legacy = b64encode(data).decode("ascii")
        if '+' in legacy and '/' in legacy:
            return legacy
        overrides = {**overrides, "host": overrides.get("host", "www") + "x"}
    raise AssertionError("no legacy token with + and / found")


class TestLegacyTokens:
    def test_standard_base64_tokens_still_decode(self):
        assert decode_apply_state(_legacy_token())["domain"] == "example.com"

    def test_url_decoded_once_still_decodes(self):
        # %2B -> '+' then read as a space, %2F -> '/', %3D -> '='
        mangled = _legacy_token().replace('+', ' ')
        assert decode_apply_state(mangled)["domain"] == "example.com"

    def test_legacy_signed_tokens_still_verify(self, app, monkeypatch):
        monkeypatch.setitem(app.config, "DC_APPLY_STATE_HMAC_KEY", "00" * 32)
        assert decode_apply_state(_legacy_token(), True)["host"].startswith("www")

    def test_padded_url_safe_tokens_decode(self):
        token = encode_apply_state(**_base_kwargs())
        padded = token + '=' * (-len(token) % 4)
        assert decode_apply_state(padded)["domain"] == "example.com"


def _raw_payload(token):
    return json.loads(gzip.decompress(_token_bytes(token)))


class TestMetadata:
    def test_token_records_the_library_and_editor_release_versions(self, app):
        from importlib.metadata import version
        from powerdnsadmin.lib.dc_version import read_release_version

        payload = _roundtrip(**_base_kwargs())
        assert payload["metadata"] == {
            "domainconnectzone": version("domainconnectzone"),
            "editor_release": read_release_version(app.root_path),
        }

    def test_metadata_is_covered_by_the_signature(self, app, monkeypatch):
        monkeypatch.setitem(app.config, "DC_APPLY_STATE_HMAC_KEY", "00" * 32)
        payload = _raw_payload(encode_apply_state(**_base_kwargs()))
        payload["metadata"]["editor_release"] = "9.9.9+pda.2099.01.1"
        forged = b64encode(gzip.compress(json.dumps(payload).encode())).decode()
        with pytest.raises(ValueError):
            decode_apply_state(forged, True)

    def test_tokens_without_metadata_still_decode(self):
        payload = _raw_payload(encode_apply_state(**_base_kwargs()))
        del payload["metadata"]
        old = b64encode(gzip.compress(json.dumps(payload).encode())).decode()
        assert "metadata" not in decode_apply_state(old)
