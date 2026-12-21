# -*- coding: utf-8 -*-
"""cloudflare_adpp.py 的本地验证：mock Cloudflare API，不联网、不使用真实凭据。

运行：python3 -m unittest discover -s examples/dns-providers/tests
"""

import importlib.util
from unittest.mock import patch
import json
import subprocess
import sys
import threading
import unittest
from http.server import BaseHTTPRequestHandler, ThreadingHTTPServer
from pathlib import Path
from urllib.parse import parse_qsl

SCRIPT_PATH = Path(__file__).resolve().parents[1] / "cloudflare_adpp.py"
SPEC = importlib.util.spec_from_file_location("cloudflare_adpp", SCRIPT_PATH)
cloudflare_adpp = importlib.util.module_from_spec(SPEC)
SPEC.loader.exec_module(cloudflare_adpp)

TEST_TOKEN = "test-token-sentinel"
ZONE_EXAMPLE = {"id": "zone-example", "name": "example.com", "status": "active"}
ZONE_NET = {"id": "zone-net", "name": "validation.net", "status": "active"}

RESPONSE_KEYS = {"provider_name", "provider_version", "protocol", "version",
                 "request_id", "action", "results", "error"}
ERROR_KEYS = {"code", "message", "side_effect", "retry_after_seconds", "provider_code"}


class MockCloudflareHandler(BaseHTTPRequestHandler):
    """最小 Cloudflare v4 兼容面：zones 列表 + dns_records CRUD。"""

    server_version = "MockCloudflare/1"

    def log_message(self, fmt, *args):  # 安静模式
        pass

    # ---- 工具 ----

    def _send(self, status, payload, extra_headers=None):
        body = json.dumps(payload).encode("utf-8")
        self.send_response(status)
        self.send_header("Content-Type", "application/json")
        self.send_header("Content-Length", str(len(body)))
        for key, value in (extra_headers or {}).items():
            self.send_header(key, value)
        self.end_headers()
        self.wfile.write(body)

    def _authorized(self):
        return self.headers.get("Authorization") == "Bearer " + TEST_TOKEN

    def _body(self):
        length = int(self.headers.get("Content-Length", "0"))
        return json.loads(self.rfile.read(length).decode("utf-8")) if length else {}

    def _segments(self):
        # /client/v4/zones/{zone}/dns_records[/{id}]
        return [s for s in self.path.split("?")[0].split("/") if s]

    def _query(self):
        fragment = self.path.split("?", 1)
        if len(fragment) < 2:
            return {}
        return dict(parse_qsl(fragment[1]))

    # ---- 路由 ----

    def do_GET(self):
        state = self.server.state
        if not self._authorized():
            return self._send(401, {"success": False, "errors": [
                {"code": 9109, "message": "Unauthorized to access requested resource"}]})
        segments = self._segments()
        query = self._query()
        if segments[:3] == ["client", "v4", "zones"] and len(segments) == 3:
            name = query.get("name", "")
            matched = state.zones.get(name, [])
            state.requests.append(("zones", name))
            if state.ambiguous_zone_names.get(name):
                matched = matched * 2
            return self._send(200, {"success": True, "result": matched})
        # 形如 /client/v4/zones/{zone}/dns_records[/{id}]
        if (segments[:3] == ["client", "v4", "zones"] and len(segments) == 5
                and segments[4] == "dns_records"):
            zone_id = segments[3]
            records = [dict(record) for record in state.records.get(zone_id, {}).values()
                       if record.get("type") == query.get("type")
                       and ("name" not in query or record.get("name") == query["name"])
                       and ("comment.startswith" not in query or
                            (record.get("comment") or "").startswith(query["comment.startswith"]))]
            page = int(query.get("page", "1"))
            return self._send(200, {
                "success": True, "result": records,
                "result_info": {"page": page, "total_pages": state.total_pages, "count": len(records)}})
        if (segments[:3] == ["client", "v4", "zones"] and len(segments) == 6
                and segments[4] == "dns_records"):
            zone_id, record_id = segments[3], segments[5]
            record = state.records.get(zone_id, {}).get(record_id)
            if record is None:
                return self._send(404, {"success": False, "errors": [
                    {"code": 81044, "message": "Record does not exist."}]})
            return self._send(200, {"success": True, "result": dict(record)})
        return self._send(404, {"success": False, "errors": [
            {"code": 7000, "message": "No route for that URI"}]})

    def do_POST(self):
        state = self.server.state
        if not self._authorized():
            return self._send(401, {"success": False, "errors": [
                {"code": 9109, "message": "Unauthorized"}]})
        segments = self._segments()
        if (segments[:3] == ["client", "v4", "zones"] and len(segments) == 5
                and segments[4] == "dns_records"):
            zone_id = segments[3]
            if zone_id not in state.records:
                return self._send(403, {"success": False, "errors": [
                    {"code": 9109, "message": "Unknown zone"}]})
            if state.fail_next_create:
                state.fail_next_create = False
                return self._send(429, {"success": False, "errors": [
                    {"code": 813, "message": "Rate limit exceeded"}]},
                    extra_headers={"Retry-After": "30"})
            if state.server_error:
                return self._send(503, {"success": False, "errors": [{"code": 9000, "message": TEST_TOKEN}]})
            body = self._body()
            if state.concurrent_create is not None:
                # Deterministic interleaving: the competing record lands after
                # our list but before the service processes our POST.
                competing = state.concurrent_create
                state.records[zone_id][competing["id"]] = competing
                state.concurrent_create = None
                return self._send(400, {"success": False, "errors": [
                    {"code": 81057, "message": "duplicate"}]})
            state.create_bodies.append(body)
            state.create_counter += 1
            record_id = "cf-record-{0}".format(state.create_counter)
            record = {"id": record_id, "type": body.get("type"),
                      "name": body.get("name"), "content": body.get("content"),
                      "ttl": body.get("ttl"), "comment": body.get("comment")}
            state.records.setdefault(zone_id, {})[record_id] = record
            return self._send(200, {"success": True, "result": dict(record)})
        return self._send(404, {"success": False, "errors": [
            {"code": 7000, "message": "No route for that URI"}]})

    def do_DELETE(self):
        state = self.server.state
        if not self._authorized():
            return self._send(401, {"success": False, "errors": [
                {"code": 9109, "message": "Unauthorized"}]})
        segments = self._segments()
        if (segments[:3] == ["client", "v4", "zones"] and len(segments) == 6
                and segments[4] == "dns_records"):
            zone_id, record_id = segments[3], segments[5]
            record = state.records.get(zone_id, {}).pop(record_id, None)
            if record is None:
                return self._send(404, {"success": False, "errors": [
                    {"code": 81044, "message": "Record does not exist."}]})
            return self._send(200, {"success": True, "result": {"id": record_id}})
        return self._send(404, {"success": False, "errors": [
            {"code": 7000, "message": "No route for that URI"}]})


class MockState:
    def __init__(self):
        self.zones = {"example.com": [ZONE_EXAMPLE], "validation.net": [ZONE_NET]}
        self.records = {"zone-example": {}, "zone-net": {}}
        self.create_counter = 0
        self.create_bodies = []
        self.fail_next_create = False
        self.concurrent_create = None
        self.total_pages = 1
        self.server_error = False
        self.ambiguous_zone_names = {}
        self.requests = []


class CloudflareAdppTest(unittest.TestCase):
    def setUp(self):
        self.state = MockState()
        self.server = ThreadingHTTPServer(("127.0.0.1", 0), MockCloudflareHandler)
        self.server.state = self.state
        self.thread = threading.Thread(target=self.server.serve_forever, daemon=True)
        self.thread.start()
        self.api_base = "http://127.0.0.1:{0}/client/v4".format(self.server.server_port)

    def tearDown(self):
        self.server.shutdown()
        self.server.server_close()

    # ---- 请求/响应构造 ----

    def custom(self, **overrides):
        values = {"api_token": TEST_TOKEN, "api_base": self.api_base}
        values.update(overrides)
        for key, value in list(values.items()):
            if value is None:
                values.pop(key)
        return values

    def context(self, **overrides):
        return {
            "provider_instance_id": "cf-test",
            "provider_profile_version": 1,
            "provider_custom": self.custom(**overrides),
        }

    def entry(self, publication_id, name="_acme-challenge.example.com.",
              value="digest-value", ttl=120, record_id=None, ownership=None):
        item = {"publication_id": publication_id, "challenge_name": name,
                "cname_chain": [name],
                "record": {"type": "TXT", "name": name, "value": value,
                           "ttl_seconds": ttl}}
        if record_id is not None:
            item["record_id"] = record_id
        if ownership is not None:
            item["ownership"] = ownership
        return item

    def run_request(self, request):
        raw = json.dumps(request).encode("utf-8")
        response, exit_code = cloudflare_adpp.handle_request_bytes(raw)
        self.assertEqual(exit_code, 0)
        self.assertIsInstance(response, dict)
        self.validate_response_shape(request, response)
        return response

    def validate_response_shape(self, request, response):
        # 镜像 host 侧 wire.rs 的 deny_unknown_fields/关联校验。
        self.assertTrue(set(response.keys()) <= RESPONSE_KEYS, response.keys())
        self.assertIn("error", response)
        self.assertEqual(response.get("protocol"), "com.astercosm.acme.adpp")
        self.assertEqual(response.get("version"), 1)
        self.assertEqual(response.get("request_id"), request.get("request_id"))
        self.assertEqual(response.get("action"), request.get("action"))
        if response.get("error") is not None:
            self.assertEqual(response["results"], [])
            self.assertTrue(set(response["error"].keys()) <= ERROR_KEYS)
            self.assertEqual(response["error"]["side_effect"], "none")
            return
        publication_ids = [entry["publication_id"] for entry in request["records"]]
        self.assertEqual(sorted(item["publication_id"] for item in response["results"]),
                         sorted(publication_ids))
        self.assertEqual(len(response["results"]), len(publication_ids))
        for item in response["results"]:
            if item["status"] == "present":
                self.assertEqual(set(item.keys()),
                                 {"publication_id", "status", "record_id", "ownership"})
                self.assertTrue(item["record_id"])
                self.assertIn(item["ownership"], ("created", "preexisting"))
            elif item["status"] in ("removed", "retained", "already_absent"):
                self.assertEqual(set(item.keys()), {"publication_id", "status"})
            elif item["status"] == "error":
                self.assertEqual(set(item.keys()),
                                 {"publication_id", "status", "error"})
                self.assertTrue(set(item["error"].keys()) <= ERROR_KEYS)
            else:
                self.fail("unknown status: {0}".format(item["status"]))

    def cleanup_request(self, entry):
        return {"protocol": "com.astercosm.acme.adpp", "version": 1,
                "request_id": "req-" + entry["publication_id"],
                "action": "cleanup", "context": self.context(),
                "records": [entry]}

    def records_by_id(self):
        merged = {}
        for records in self.state.records.values():
            merged.update(records)
        return merged

    # ---- 用例 ----

    def test_omitted_ttl_creates_without_ttl_so_cloudflare_uses_its_default(self):
        entry = self.entry("pub-default-ttl")
        del entry["record"]["ttl_seconds"]
        request = {"protocol": "com.astercosm.acme.adpp", "version": 1,
                   "request_id": "req-default-ttl", "action": "present",
                   "context": self.context(), "records": [entry]}
        response = self.run_request(request)
        self.assertIsNone(response["error"])
        self.assertEqual(response["results"][0]["status"], "present")
        self.assertEqual(len(self.state.create_bodies), 1)
        self.assertNotIn("ttl", self.state.create_bodies[0])
        # A requested TTL is still sent, clamped to Cloudflare's range.
        clamped = self.entry("pub-low-ttl", value="other-value", ttl=1)
        request["records"] = [clamped]
        request["request_id"] = "req-low-ttl"
        response = self.run_request(request)
        self.assertIsNone(response["error"])
        self.assertEqual(self.state.create_bodies[1]["ttl"], 60)

    def present(self, entry, **custom):
        request = {"protocol": cloudflare_adpp.PROTOCOL_ID, "version": 1,
                   "request_id": "req-present", "action": "present",
                   "context": self.context(**custom), "records": [entry]}
        return self.run_request(request)["results"][0]

    def test_competing_publications_must_not_borrow_or_clean_each_others_value(self):
        first = self.entry("a" * 127 + "1")
        second = self.entry("a" * 127 + "2")
        receipt = self.present(first)
        self.assertEqual(receipt["ownership"], "created")
        self.assertEqual(self.present(first), receipt)
        result = self.present(second)
        self.assertEqual(result["status"], "error", "foreign publication was borrowed")
        self.assertEqual(result["error"]["code"], "record_conflict")
        self.assertEqual(len(self.state.create_bodies), 1)
        self.assertLessEqual(len(self.state.create_bodies[0]["comment"]), 100)
        second.update(record_id=receipt["record_id"], ownership="created")
        denied = self.run_request(self.cleanup_request(second))["results"][0]
        self.assertEqual(denied["error"]["code"], "record_not_owned")
        self.assertEqual(len(self.records_by_id()), 1)

    def test_same_owner_distinct_values_are_independent_and_tuple_changes_conflict(self):
        first = self.entry("pub-one")
        receipt = self.present(first)
        for changed in [self.entry("pub-one", value="other"), self.entry("pub-one", ttl=180),
                        self.entry("pub-one", name="_acme-challenge.other.example.com.")]:
            with self.subTest(changed=changed):
                result = self.present(changed)
                self.assertEqual(result["status"], "error", "publication was retargeted")
                self.assertEqual(result["error"]["code"], "record_conflict")
        sibling = self.entry("pub-two", value="other")
        self.assertEqual(self.present(sibling)["ownership"], "created")
        first.update(record_id=receipt["record_id"], ownership="created")
        self.assertEqual(self.run_request(self.cleanup_request(first))["results"][0]["status"], "removed")
        self.assertEqual([item["content"] for item in self.records_by_id().values()], ["other"])

    def test_cleanup_rejects_a_changed_comment_even_if_id_and_value_still_match(self):
        entry = self.entry("pub-own")
        receipt = self.present(entry)
        entry.update(record_id=receipt["record_id"], ownership="created")
        record = next(iter(self.records_by_id().values()))
        record["comment"] = "managed elsewhere"
        result = self.run_request(self.cleanup_request(entry))["results"][0]
        self.assertEqual(result["status"], "error", "changed marker allowed deletion")
        self.assertEqual(result["error"]["code"], "record_not_owned")
        self.assertIn(record["id"], self.records_by_id())

    def test_cleanup_is_bound_to_the_original_zone_and_object(self):
        entry = self.entry("pub-zone")
        receipt = self.present(entry)
        entry.update(record_id=receipt["record_id"], ownership="created")
        self.assertNotIn("zone-example", receipt["record_id"])
        # No record exists in the wrong zone. A lookup there would turn a
        # zone mismatch into false success (already_absent).
        request = self.cleanup_request(entry)
        request["context"] = self.context(zone_id="zone-net")
        missing = self.run_request(request)["results"][0]
        self.assertEqual(missing["status"], "error", "wrong zone was consulted")
        self.assertEqual(missing["error"]["code"], "record_not_owned")
        self.state.records["zone-net"] = self.state.records["zone-example"].copy()
        result = self.run_request(request)["results"][0]
        self.assertEqual(result["status"], "error", "colliding ID in a different zone allowed deletion")
        self.assertEqual(result["error"]["code"], "record_not_owned")
        self.assertEqual(self.state.records["zone-net"], self.state.records["zone-example"])

    def test_duplicate_create_reconciles_own_marker_but_rejects_competitor(self):
        original = self.entry("winner")
        receipt = self.present(original)
        region = self.state.records["zone-example"]
        self.state.concurrent_create = region.pop("cf-record-1")
        self.assertEqual(self.present(original), receipt)
        self.state.concurrent_create = region.pop("cf-record-1")
        conflict = self.present(self.entry("loser"))
        self.assertEqual(conflict["status"], "error", "borrowed the winner after duplicate create")
        self.assertEqual(conflict["error"]["code"], "record_conflict")
        self.assertEqual(len(region), 1)

    def test_server_failure_after_dispatch_is_unknown_and_does_not_echo_secrets(self):
        self.state.server_error = True
        result = self.present(self.entry("server-failure"))
        self.assertEqual(result["error"]["side_effect"], "unknown")
        self.assertNotIn(TEST_TOKEN, json.dumps(result))

    def test_disagreeing_lists_and_unmarked_create_do_not_confirm_publication(self):
        entry = self.entry("conflict")
        self.present(entry)
        original = list(self.records_by_id().values())
        with patch.object(cloudflare_adpp.CloudflareClient, "list_txt", side_effect=[original, []]):
            result = self.present(entry)
        self.assertEqual(result["status"], "error", "mismatching lists allowed a new write")
        self.assertEqual(result["error"]["code"], "record_conflict")
        self.assertEqual(len(self.state.create_bodies), 1)
        with patch.object(cloudflare_adpp.CloudflareClient, "call", side_effect=[
            {"result": [], "result_info": {"total_pages": 1}},
            {"result": [], "result_info": {"total_pages": 1}},
            {"result": {"id": "wrong"}},
        ]):
            result = self.present(entry, zone_id="zone-example")
        self.assertEqual(result["status"], "error", "accepted incomplete creation evidence")
        self.assertEqual(result["error"]["side_effect"], "unknown")

    def test_unrelated_not_found_does_not_complete_cleanup(self):
        entry = self.entry("pub-404")
        receipt = self.present(entry)
        entry.update(record_id=receipt["record_id"], ownership="created")
        error = cloudflare_adpp.CloudflareApiError("internal_error", "missing zone", 404, provider_code="7003")
        request = self.cleanup_request(entry)
        request["context"] = self.context(zone_id="zone-example")
        with patch.object(cloudflare_adpp.CloudflareClient, "call", side_effect=error):
            result = self.run_request(request)["results"][0]
        self.assertEqual(result["status"], "error")
        self.assertEqual(len(self.records_by_id()), 1)

    def test_legacy_marker_and_unscoped_receipt_fail_closed(self):
        publication = "x" * 43
        entry = self.entry(publication)
        self.state.records["zone-example"]["legacy"] = {
            "id": "legacy", "type": "TXT", "name": "_acme-challenge.example.com",
            "content": "digest-value", "comment": publication}
        result = self.present(entry)
        self.assertEqual(result["status"], "error", "legacy marker was borrowed")
        self.assertEqual(result["error"]["code"], "record_conflict")
        entry.update(record_id="legacy", ownership="created")
        cleanup = self.run_request(self.cleanup_request(entry))["results"][0]
        self.assertEqual(cleanup["error"]["code"], "record_not_owned")
        self.assertIn("legacy", self.records_by_id())

    def test_incomplete_listing_does_not_authorize_creation(self):
        self.state.total_pages = cloudflare_adpp.LIST_MAX_PAGES + 1
        result = self.present(self.entry("incomplete"))
        self.assertEqual(result["status"], "error", "wrote after incomplete listing")
        self.assertEqual(result["error"]["code"], "provider_unavailable")
        self.assertEqual(self.state.create_bodies, [])

    def test_cleanup_rejects_another_object_at_the_saved_endpoint(self):
        entry = self.entry("object")
        receipt = self.present(entry)
        entry.update(record_id=receipt["record_id"], ownership="created")
        record = next(iter(self.records_by_id().values()))
        record["id"] = "different-object"
        result = self.run_request(self.cleanup_request(entry))["results"][0]
        self.assertEqual(result["status"], "error", "wrong object ID was deleted")
        self.assertEqual(result["error"]["code"], "record_not_owned")
        self.assertEqual(len(self.records_by_id()), 1)

    def test_invalid_identity_is_rejected_before_provider_io(self):
        for identity in ["x" * 129, "", "bad/id", "not ascii ☁"]:
            with self.subTest(identity=identity):
                request = self.cleanup_request(self.entry(identity))
                response = self.run_request(request)
                self.assertEqual(response["error"]["code"], "invalid_request")
                self.assertEqual(self.state.requests, [])

    def test_present_create_then_cleanup_removes(self):
        request = {"protocol": "com.astercosm.acme.adpp", "version": 1,
                   "request_id": "req-1", "action": "present",
                   "context": self.context(),
                   "records": [self.entry("pub-one")]}
        response = self.run_request(request)
        self.assertIsNone(response["error"])
        result = response["results"][0]
        self.assertEqual(result["status"], "present")
        self.assertEqual(result["ownership"], "created")
        record = next(iter(self.records_by_id().values()))
        self.assertTrue(record["comment"].startswith("asteracme-"))
        self.assertTrue(result["record_id"].endswith(":" + record["id"]))
        self.assertEqual(record["content"], "digest-value")
        self.assertEqual(record["ttl"], 120)

        entry = request["records"][0]
        entry["record_id"] = result["record_id"]
        entry["ownership"] = result["ownership"]
        cleanup = self.run_request(self.cleanup_request(entry))
        self.assertEqual(cleanup["results"][0]["status"], "removed")
        self.assertEqual(self.records_by_id(), {})

        cleanup_again = self.run_request(self.cleanup_request(entry))
        self.assertEqual(cleanup_again["results"][0]["status"], "already_absent")

    def test_present_retries_reuse_same_record(self):
        entry = self.entry("pub-retry")
        first = self.run_request({"protocol": "com.astercosm.acme.adpp", "version": 1,
                                  "request_id": "req-r1", "action": "present",
                                  "context": self.context(), "records": [entry]})
        second = self.run_request({"protocol": "com.astercosm.acme.adpp", "version": 1,
                                   "request_id": "req-r2", "action": "present",
                                   "context": self.context(), "records": [entry]})
        self.assertEqual(first["results"][0]["record_id"],
                         second["results"][0]["record_id"])
        self.assertEqual(second["results"][0]["ownership"], "created")
        self.assertEqual(len(self.records_by_id()), 1)

    def test_preexisting_value_is_flagged_and_retained(self):
        self.state.records["zone-example"]["user-record"] = {
            "id": "user-record", "type": "TXT", "name": "_acme-challenge.example.com",
            "content": "digest-value", "ttl": 300, "comment": "user owns this"}
        entry = self.entry("pub-pre")
        response = self.run_request({"protocol": "com.astercosm.acme.adpp",
                                     "version": 1, "request_id": "req-p1",
                                     "action": "present", "context": self.context(),
                                     "records": [entry]})
        self.assertEqual(response["results"][0]["ownership"], "preexisting")
        entry["record_id"] = response["results"][0]["record_id"]
        entry["ownership"] = "preexisting"
        cleanup = self.run_request(self.cleanup_request(entry))
        self.assertEqual(cleanup["results"][0]["status"], "retained")
        self.assertIn("user-record", self.records_by_id())

    def test_batch_partial_failure_keeps_successful_results(self):
        good = self.entry("pub-good")
        bad = self.entry("pub-bad", name="_acme-challenge.nowhere.invalid.")
        response = self.run_request({"protocol": "com.astercosm.acme.adpp",
                                     "version": 1, "request_id": "req-b1",
                                     "action": "present", "context": self.context(),
                                     "records": [good, bad]})
        self.assertIsNone(response["error"])
        statuses = {item["publication_id"]: item for item in response["results"]}
        self.assertEqual(statuses["pub-good"]["status"], "present")
        self.assertEqual(statuses["pub-bad"]["status"], "error")
        self.assertEqual(statuses["pub-bad"]["error"]["code"], "zone_not_found")

    def test_request_level_errors(self):
        base = {"records": [self.entry("pub-x")]}
        cases = [
            ({"protocol": "other.protocol", "version": 1, "request_id": "r",
              "action": "present", "context": self.context(),
              "records": base["records"]},
             "invalid_request"),
            ({"protocol": "com.astercosm.acme.adpp", "version": 2, "request_id": "r",
              "action": "present", "context": self.context(),
              "records": base["records"]},
             "unsupported_version"),
            ({"protocol": "com.astercosm.acme.adpp", "version": 1, "request_id": "r",
              "action": "renew", "context": self.context(),
              "records": base["records"]},
             "unsupported_action"),
            ({"protocol": "com.astercosm.acme.adpp", "version": 1, "request_id": "r",
              "action": "present",
              "context": self.context(api_token=None), "records": base["records"]},
             "credentials_unavailable"),
            ({"protocol": "com.astercosm.acme.adpp", "version": 1, "request_id": "r",
              "action": "present",
              "context": self.context(api_token=None,
                                      token_file="/nonexistent/token"),
              "records": base["records"]},
             "credentials_unavailable"),
        ]
        for request, expected in cases:
            response = self.run_request(request)
            self.assertIsNotNone(response["error"])
            self.assertEqual(response["error"]["code"], expected)
            self.assertEqual(response["results"], [])

    def test_rate_limited_carries_retry_hint(self):
        self.state.fail_next_create = True
        response = self.run_request({"protocol": "com.astercosm.acme.adpp",
                                     "version": 1, "request_id": "req-rl",
                                     "action": "present", "context": self.context(),
                                     "records": [self.entry("pub-rl")]})
        error = response["results"][0]["error"]
        self.assertEqual(error["code"], "rate_limited")
        self.assertEqual(error["retry_after_seconds"], 30)
        # 被明确拒绝，未产生写入：side_effect 为 none。
        self.assertEqual(error["side_effect"], "none")

    def test_record_semantics_are_rejected_per_record(self):
        bad_type = self.entry("pub-a")
        bad_type["record"]["type"] = "A"
        bad_ttl = self.entry("pub-ttl")
        bad_ttl["record"]["ttl_seconds"] = 0
        response = self.run_request({"protocol": "com.astercosm.acme.adpp",
                                     "version": 1, "request_id": "req-v",
                                     "action": "present", "context": self.context(),
                                     "records": [bad_type, bad_ttl]})
        errors = {item["publication_id"]: item["error"]["code"]
                  for item in response["results"]}
        self.assertEqual(errors, {"pub-a": "invalid_request",
                                  "pub-ttl": "invalid_request"})
        self.assertEqual(self.records_by_id(), {})

    def test_cleanup_fail_closed_on_value_mismatch(self):
        entry = self.entry("pub-own")
        response = self.run_request({"protocol": "com.astercosm.acme.adpp",
                                     "version": 1, "request_id": "req-o1",
                                     "action": "present", "context": self.context(),
                                     "records": [entry]})
        record_id = next(iter(self.records_by_id()))
        # 篡改记录内容：所有权不再可证明，必须失败且不删除。
        self.state.records["zone-example"][record_id]["content"] = "someone-else"
        entry["record_id"] = response["results"][0]["record_id"]
        entry["ownership"] = "created"
        cleanup = self.run_request(self.cleanup_request(entry))
        self.assertEqual(cleanup["results"][0]["status"], "error")
        self.assertEqual(cleanup["results"][0]["error"]["code"], "record_not_owned")
        self.assertIn(record_id, self.state.records["zone-example"])

    def test_zone_ambiguous_fails_closed(self):
        self.state.ambiguous_zone_names["example.com"] = True
        response = self.run_request({"protocol": "com.astercosm.acme.adpp",
                                     "version": 1, "request_id": "req-am",
                                     "action": "present", "context": self.context(),
                                     "records": [self.entry("pub-am")]})
        error = response["results"][0]["error"]
        self.assertEqual(error["code"], "zone_ambiguous")
        self.assertEqual(self.records_by_id(), {})

    def test_error_messages_never_contain_the_token(self):
        response = self.run_request({"protocol": "com.astercosm.acme.adpp",
                                     "version": 1, "request_id": "req-s",
                                     "action": "present",
                                     "context": self.context(
                                         api_token="wrong-token"),
                                     "records": [self.entry("pub-s")]})
        rendered = json.dumps(response)
        self.assertNotIn("wrong-token", rendered)
        self.assertNotIn(TEST_TOKEN, rendered)
        self.assertIsNone(response["error"])
        error = response["results"][0]["error"]
        self.assertEqual(error["code"], "authentication_failed")
        self.assertEqual(error["side_effect"], "none")


class SubprocessSmokeTest(unittest.TestCase):
    """以子进程方式验证完整的 stdin/stdout 管道契约（mock API，不联网）。"""

    @unittest.skipUnless(SCRIPT_PATH.exists(), "script missing")
    def test_script_roundtrip(self):
        # 起 mock server、喂请求、断言单行 JSON + 换行 + 退出码 0。
        state = MockState()
        server = ThreadingHTTPServer(("127.0.0.1", 0), MockCloudflareHandler)
        server.state = state
        threading.Thread(target=server.serve_forever, daemon=True).start()
        try:
            api_base = "http://127.0.0.1:{0}/client/v4".format(server.server_port)
            request = {
                "protocol": "com.astercosm.acme.adpp", "version": 1,
                "request_id": "req-sub", "action": "present",
                "context": {"provider_instance_id": "cf-sub",
                            "provider_profile_version": 1,
                            "provider_custom": {"api_token": TEST_TOKEN,
                                                "api_base": api_base}},
                "records": [{"publication_id": "pub-sub",
                             "challenge_name": "_acme-challenge.example.com.",
                             "cname_chain": ["_acme-challenge.example.com."],
                             "record": {"type": "TXT",
                                        "name": "_acme-challenge.example.com.",
                                        "value": "subprocess-value",
                                        "ttl_seconds": 120}}],
            }
            interpreter = sys.executable
            proc = subprocess.run(
                [interpreter, str(SCRIPT_PATH)],
                input=json.dumps(request).encode("utf-8"),
                stdout=subprocess.PIPE, stderr=subprocess.PIPE, timeout=30)
            self.assertEqual(proc.returncode, 0, proc.stderr)
            self.assertTrue(proc.stdout.endswith(b"\n"))
            self.assertEqual(proc.stdout.count(b"\n"), 1)
            response = json.loads(proc.stdout.decode("utf-8"))
            self.assertEqual(response["request_id"], "req-sub")
            self.assertIsNone(response["error"])
            self.assertEqual(response["results"][0]["ownership"], "created")
            # A second executable invocation has no memory of the first one.
            # Reconcile a lost response from the marker alone, then clean up.
            receipt = response["results"][0]
            for action in ("present", "cleanup"):
                request["request_id"] = "next-" + action
                request["action"] = action
                if action == "cleanup":
                    request["records"][0].update(record_id=receipt["record_id"], ownership="created")
                again = subprocess.run([interpreter, str(SCRIPT_PATH)], input=json.dumps(request).encode(),
                                       capture_output=True, timeout=30, check=True)
                self.assertNotIn(TEST_TOKEN.encode(), again.stdout + again.stderr)
                result = json.loads(again.stdout)["results"][0]
                if action == "present":
                    self.assertEqual(result, receipt)
                    self.assertEqual(state.create_counter, 1)
                else:
                    self.assertEqual(result["status"], "removed")
                    self.assertFalse(state.records["zone-example"])
        finally:
            server.shutdown()
            server.server_close()


if __name__ == "__main__":
    unittest.main()
