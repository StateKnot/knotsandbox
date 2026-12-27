#!/usr/bin/env python3
"""Validate cross-language DTO examples against the actual OpenAPI schemas."""
import copy
import json
from pathlib import Path
import unittest

from jsonschema import Draft202012Validator, FormatChecker
import yaml


ROOT = Path(__file__).resolve().parents[2]
DOCUMENT = yaml.safe_load((ROOT / "openapi/sandbox-api.yaml").read_text())
SCHEMAS = DOCUMENT["components"]["schemas"]
SECURITY = json.loads(
    (ROOT / "tests/fixtures/security/instance-security.json").read_text()
)
AUTOMATION_CAPABILITIES = json.loads(
    (ROOT / "sdk/typescript/test/fixtures/capabilities-automation.json").read_text()
)
AUTOMATION_NOTIFICATION = json.loads(
    (ROOT / "sdk/typescript/test/fixtures/automation-notification.json").read_text()
)
VALIDATOR = Draft202012Validator(
    {"$ref": "#/components/schemas/InstanceSecurity", "components": DOCUMENT["components"]},
    # Construction fails when either required checker is unavailable; the
    # standard unrestricted checker silently accepts unknown formats.
    format_checker=FormatChecker(formats=["date-time", "uuid"]),
)


def references(value):
    if isinstance(value, dict):
        if "$ref" in value:
            yield value["$ref"]
        for item in value.values():
            yield from references(item)
    elif isinstance(value, list):
        for item in value:
            yield from references(item)


def schema_validator(name):
    return Draft202012Validator(
        {"$ref": f"#/components/schemas/{name}", "components": DOCUMENT["components"]},
        format_checker=FormatChecker(formats=["date-time", "uuid"]),
    )


class ApiContract(unittest.TestCase):
    def test_creation_catalog_pages_are_scoped_and_do_not_expose_private_configuration(self):
        uid = "054b2852-e684-43d1-9511-139e1a656c2c"
        stamp = "2026-12-28T00:00:00.000001Z"
        common = dict(name="approved", version="9223372036854775807", created_at=stamp)
        template = dict(common, template_version_id=uid, image_digest="sha256:" + "a"*64,
                        runner_version="1.2.3", workload_profile="TASK")
        profile = dict(common, security_profile_id=uid)
        for route, schema, row in [
            ("templates", "TemplateVersionPage", template),
            ("security-profiles", "SecurityProfilePage", profile),
        ]:
            endpoint = DOCUMENT["paths"]["/v1/" + route]
            self.assertEqual(set(endpoint), {"parameters", "get"})
            self.assertEqual(endpoint["parameters"], [{"$ref": "#/components/parameters/TenantId"}])
            method = endpoint["get"]
            self.assertEqual({p["name"] for p in method["parameters"]}, {"project_id", "limit", "cursor", "name", "version"})
            self.assertEqual(method["responses"]["200"]["content"]["application/json"]["schema"],
                             {"$ref": "#/components/schemas/" + schema})
            page = dict(tenant_id=uid, project_id=uid, cutoff=stamp, next_cursor=None, items=[row])
            check = schema_validator(schema)
            check.validate(page)
            check.validate(dict(page, items=[]))
            for extra in [dict(image_ref="private"), dict(capabilities={}), dict(rules={}),
                          dict(version=1), dict(version="0"), dict(version="01")]:
                self.assertFalse(check.is_valid(dict(page, items=[dict(row, **extra)])))
            for invalid in [dict(page, items=[row]*101), dict(page, project_id=None),
                            dict(page, next_cursor=""), dict(page, items=[profile if row is template else template])]:
                self.assertFalse(check.is_valid(invalid))

    def test_project_idle_defaults_only_supply_a_duration_to_new_instances(self):
        route = DOCUMENT["paths"]["/v1/projects/{id}/idle-policy"]
        self.assertIn("ETag", route["get"]["responses"]["200"]["headers"])
        self.assertEqual({p["$ref"].split("/")[-1] for p in route["put"]["parameters"]},
                         {"IfMatch", "IdempotencyKey"})
        change = schema_validator("ProjectIdleChange")
        active = dict(mode="STOP_AFTER_PLATFORM_IDLE", timeout_seconds=86399)
        change.validate(active)
        change.validate(dict(mode="DISABLED"))
        for invalid in (dict(active, timeout_seconds=86400), dict(active, timeout_seconds=0),
                        dict(active, mode="DISABLED"), dict(active, confirm_task_vm_stop=True),
                        dict(active, principal_id="other"), dict(mode=active["mode"])):
            self.assertFalse(change.is_valid(invalid))
        output = schema_validator("ProjectIdleDefault")
        expected = dict(project_id="054b2852-e684-43d1-9511-139e1a656c2c", version="2", **active)
        output.validate(expected)
        self.assertFalse(output.is_valid(dict(expected, version=2)))
        self.assertFalse(output.is_valid(dict(expected, mode="DISABLED")))
        frozen = schema_validator("IdleCreationDefault")
        service = dict(project_version="2", workload_profile="PERSISTENT_SERVICE", timeout_seconds=None)
        frozen.validate(service)
        self.assertFalse(frozen.is_valid(dict(service,timeout_seconds=5)))

    def test_idle_writes_need_confirmation_a_version_and_an_idempotency_key(self):
        route = DOCUMENT["paths"]["/v1/instances/{id}/idle-policy"]
        self.assertIn("X-Instance-ETag", route["get"]["responses"]["200"]["headers"])
        put = route["put"]
        self.assertEqual({p["$ref"].split("/")[-1] for p in put["parameters"]},
                         {"IfMatch", "IdempotencyKey"})
        validator = schema_validator("IdlePolicyChange")
        expiry = "2026-11-01T01:00:00Z"
        enable = dict(action="ENABLE", timeout_seconds=600, confirm_task_vm_stop=True,
                      delegation_expires_at=expiry)
        validator.validate(enable)
        inherit = dict(action="ENABLE_DEFAULT",confirm_task_vm_stop=True,delegation_expires_at=expiry)
        validator.validate(inherit)
        self.assertFalse(validator.is_valid(dict(inherit,timeout_seconds=42)))
        self.assertFalse(validator.is_valid(dict(inherit,confirm_task_vm_stop=False)))
        for action in ("PAUSE", "REVOKE", "EXEMPT"):
            validator.validate(dict(action=action))
            self.assertFalse(validator.is_valid(dict(enable, action=action)))
        validator.validate(dict(action="PROTECT", until=expiry))
        for bad in (dict(action="PROTECT"), dict(enable, confirm_task_vm_stop=False),
                    dict(enable, timeout_seconds=0), dict(enable, timeout_seconds=86401),
                    dict(enable, delegation_expires_at="tomorrow"), dict(enable, principal_id="x")):
            self.assertFalse(validator.is_valid(bad))

    def test_idle_snapshot_requires_explicit_nulls_and_never_exposes_activity_ids(self):
        route = DOCUMENT["paths"]["/v1/instances/{id}/idle-policy"]
        response = route["get"]["responses"]["200"]["content"]["application/json"]
        self.assertEqual(response["schema"]["$ref"], "#/components/schemas/IdlePolicySnapshot")
        validator = schema_validator("IdlePolicySnapshot")
        snapshot = {
            "instance_id": "00000000-0000-4000-8000-000000000001",
            "evaluated_at": "2026-11-01T00:00:00Z",
            "compute_lease_expires_at": "2026-11-01T01:00:00Z",
            "idle_timeout_seconds": None, "last_activity_at": None,
            "idle_since": None, "idle_deadline": None,
            "idle_status": "DISABLED", "due_stop_reason": None,
        }
        validator.validate(snapshot)
        for field in snapshot:
            self.assertFalse(validator.is_valid({k: v for k, v in snapshot.items() if k != field}))
        elapsed = dict(snapshot, idle_status="ELAPSED", idle_timeout_seconds="60",
                       idle_since="2026-10-31T23:59:00Z", idle_deadline=snapshot["evaluated_at"],
                       due_stop_reason="IDLE")
        validator.validate(elapsed)
        for invalid in ({"activity_id": snapshot["instance_id"]}, {"idle_timeout_seconds": 60},
                        {"idle_timeout_seconds": "0"}, {"due_stop_reason": "USER_REQUESTED"},
                        {"idle_status": "LOW_CPU"}, {"idle_deadline": "soon"}):
            self.assertFalse(validator.is_valid({**elapsed, **invalid}))

    def test_file_transfer_operation_is_a_durable_operation_category(self):
        validator = schema_validator("Operation")
        identifier = "00000000-0000-4000-8000-000000000001"
        operation = {
            "id": identifier, "tenant_id": identifier, "project_id": identifier,
            "instance_id": identifier, "workspace_id": identifier,
            "kind": "FILE_TRANSFER", "status": "QUEUED", "stage": "QUEUED", "attempts": 0,
            "error": None, "created_at": "2026-11-02T00:00:00Z", "updated_at": "2026-11-02T00:00:00Z",
        }
        validator.validate(operation)
        operation["kind"] = "UNKNOWN_OPERATION"
        self.assertTrue(list(validator.iter_errors(operation)))

    def test_destructive_requests_require_explicit_typed_acknowledgements(self):
        for name, valid, invalid in (
            ("CancelExecution", {"hard_stop_instance": True},
             ({}, {"hard_stop_instance": False}, {"hard_stop_instance": "true"},
              {"hard_stop_instance": None}, {"hard_stop_instance": True, "ignore_version": True})),
            ("DeleteWorkspace", {"confirm_workspace_id": "00000000-0000-4000-8000-000000000001"},
             ({}, {"confirm_workspace_id": True}, {"confirm_workspace_id": None},
              {"confirm_workspace_id": "not-a-uuid"},
              {"confirm_workspace_id": "00000000-0000-4000-8000-000000000001", "force": True})),
        ):
            with self.subTest(schema=name):
                validator = schema_validator(name)
                validator.validate(valid)
                for value in invalid:
                    with self.subTest(body=value):
                        self.assertTrue(list(validator.iter_errors(value)))
        # Matching confirm_workspace_id to the path is an API behavior; a
        # JSON Schema validates the UUID shape, not its relation to the URL.

    def test_workspace_retention_has_three_disjoint_commands(self):
        validator = schema_validator("WorkspaceRetentionChange")
        expiry = "2026-12-29T10:00:00Z"
        extend = {"action": "EXTEND", "retention_until": expiry}
        confirm = {"action": "AUTHORIZE_DELETE", "authorization_expires_at": expiry,
                   "confirm_workspace_id": "00000000-0000-4000-8000-000000000001"}
        revoke = {"action": "REVOKE_DELETE"}
        for valid in (extend, confirm, revoke):
            validator.validate(valid)
            for key in valid:
                self.assertTrue(list(validator.iter_errors({k: v for k, v in valid.items() if k != key})))
            self.assertTrue(list(validator.iter_errors({**valid, "force": True})))
        for invalid in ({**confirm, **extend}, {**extend, **revoke}, {**confirm, "confirm_workspace_id": "other"}):
            self.assertTrue(list(validator.iter_errors(invalid)))

    def test_automation_start_default_ttl_preserves_null_and_integer_limits(self):
        validator = schema_validator("AutomationAction")
        validator.validate({"kind": "START"})
        for value in (None, 60, 86400):
            with self.subTest(ttl=value):
                validator.validate({"kind": "START", "ttl_seconds": value})
        for value in (59, 86401, True, "60", 60.5):
            with self.subTest(invalid_ttl=value):
                self.assertTrue(list(validator.iter_errors({"kind": "START", "ttl_seconds": value})))

    def test_automation_nullable_response_fields_are_required_and_keep_nonnull_constraints(self):
        identifier = "00000000-0000-4000-8000-000000000001"
        timestamp = "2026-11-02T00:00:00Z"
        automation = {
            "id": identifier, "tenant_id": identifier, "project_id": identifier,
            "instance_id": identifier, "workspace_id": identifier, "creator_principal_id": identifier,
            "name": "finite-start", "action_kind": "START", "trigger_kind": "ONCE",
            "scheduled_at": timestamp, "cron_expression": None, "event_type": None,
            "event_aggregate_id": None, "next_due_at": timestamp, "status": "ACTIVE", "version": 1,
            "run_budget": 1, "emitted_runs": 0, "minimum_interval_seconds": 60, "grace_seconds": 1,
            "delegation_expires_at": timestamp, "delegation_revoked_at": None,
            "created_at": timestamp, "updated_at": timestamp,
        }
        run = {
            "id": identifier, "tenant_id": identifier, "project_id": identifier,
            "automation_id": identifier, "version": 1, "automation_version": 1,
            "scheduled_for": timestamp, "source_event_id": None, "source_event_sequence": None,
            "skipped_through": None, "operation_kind": "START", "expected_resource_version": 1,
            "expected_generation": 0, "status": "PENDING", "operation_id": None, "failure_code": None,
            "deadline": timestamp, "created_at": timestamp, "updated_at": timestamp, "completed_at": None,
        }
        # These literals exercise the public DTOs, including all required keys.
        # Do not strip schema constraints or derive accepted values from them:
        # Draft 2020-12 silently ignores the old OpenAPI 3.0 nullable keyword.
        for name, original, cases in (
            ("Automation", automation, (
                ("scheduled_at", timestamp, "not-a-timestamp"),
                ("cron_expression", "0 * * * *", 1),
                ("event_type", "INSTANCE_STOPPED", True),
                ("event_aggregate_id", identifier, "not-a-uuid"),
                ("next_due_at", timestamp, "not-a-timestamp"),
                ("delegation_revoked_at", timestamp, "not-a-timestamp"),
            )),
            ("AutomationRun", run, (
                ("scheduled_for", timestamp, "not-a-timestamp"),
                ("source_event_id", identifier, "not-a-uuid"),
                ("source_event_sequence", 1, 0),
                ("skipped_through", timestamp, "not-a-timestamp"),
                ("operation_id", identifier, "not-a-uuid"),
                ("failure_code", "EXECUTION_FAILED", True),
                ("completed_at", timestamp, "not-a-timestamp"),
            )),
            ("AutomationPage", {"items": [automation], "next_cursor": None, "cutoff": timestamp}, (
                ("next_cursor", "signed-continuation", 1),
            )),
            ("AutomationRunPage", {"items": [run], "next_cursor": None, "cutoff": timestamp}, (
                ("next_cursor", "signed-continuation", 1),
            )),
        ):
            validator = schema_validator(name)
            validator.validate(original)
            for field, nonnull, invalid in cases:
                for replacement in (None, nonnull):
                    with self.subTest(schema=name, field=field, accepted=replacement):
                        value = copy.deepcopy(original)
                        value[field] = replacement
                        validator.validate(value)
                with self.subTest(schema=name, field=field, invalid=invalid):
                    value = copy.deepcopy(original)
                    value[field] = invalid
                    self.assertTrue(list(validator.iter_errors(value)))
                with self.subTest(schema=name, missing=field):
                    value = copy.deepcopy(original)
                    del value[field]
                    self.assertTrue(list(validator.iter_errors(value)))

    def test_host_efficiency_metrics_preserve_units_and_missing_values(self):
        validator = Draft202012Validator(
            {"$ref": "#/components/schemas/MetricSeries", "components": DOCUMENT["components"]},
            format_checker=FormatChecker(formats=["date-time", "uuid"]),
        )
        for metric, unit, value in (
            ("VM_CPU_THROTTLED_PERIODS_PER_SECOND", "periods_per_second", 2.0),
            ("VM_CPU_THROTTLED_SECONDS_PER_SECOND", "seconds_per_second", 1.5),
            ("VM_MEMORY_ANON_BYTES", "bytes", 4096),
            ("VM_MEMORY_FILE_BYTES", "bytes", 8192),
            ("VM_MEMORY_OOM_EVENTS_PER_SECOND", "events_per_second", 0),
            ("VM_MEMORY_OOM_KILLS_PER_SECOND", "events_per_second", 0.2),
        ):
            with self.subTest(metric=metric):
                series = {"metric": metric, "unit": unit, "source": "HOST_VM_RUNTIME", "stale_after_seconds": 60,
                          "points": [{"evaluated_at": "2026-10-12T00:00:00Z", "observed_at": "2026-10-12T00:00:00Z",
                                      "value": value, "status": "FRESH", "collector_replica": "a"},
                                     {"evaluated_at": "2026-10-12T00:00:15Z", "observed_at": None,
                                      "value": None, "status": "MISSING", "collector_replica": None}]}
                validator.validate(series)
                invalid = copy.deepcopy(series)
                invalid["metric"] = "GPU_UTILIZATION"
                self.assertTrue(list(validator.iter_errors(invalid)))
                invalid = copy.deepcopy(series)
                invalid["points"][0]["value"] = -1
                self.assertTrue(list(validator.iter_errors(invalid)))

    def test_runtime_approval_is_optional_typed_and_free_of_private_fields(self):
        schema = SCHEMAS["AuditRecord"]
        self.assertNotIn("runtime_approval", schema["required"])
        self.assertNotIn("details", schema["properties"])
        validator = Draft202012Validator(
            {**schema["properties"]["runtime_approval"], "components": DOCUMENT["components"]},
            format_checker=FormatChecker(),
        )
        approval = {
            "template_version_id": "0b5f6173-a76a-43d4-8694-01aa71f0ba87",
            "security_policy_version_id": "f40f7e40-3b74-43ff-b81c-0b3414d776f2",
            "template_version": 7, "security_policy_version": 9,
            "image_digest": "sha256:" + "a" * 64, "runner_version": "1.0.0",
        }
        validator.validate(approval)
        for field in approval:
            with self.subTest(missing=field):
                self.assertFalse(validator.is_valid({k: v for k, v in approval.items() if k != field}))
        for invalid in ({"image_digest": "latest"}, {"template_version": 0},
                        {"runner_version": ""}, {"security_policy_version_id": "invalid"},
                        {"rules": {}}, {"command": "private"}, {"ticket": "private"}):
            self.assertFalse(validator.is_valid({**approval, **invalid}))

    def test_tenant_audit_projection_rejects_project_records_and_private_details(self):
        page = json.loads((ROOT / "sdk/typescript/test/fixtures/tenant-audit-page.json").read_text())
        validator = Draft202012Validator(
            {"$ref": "#/components/schemas/TenantAuditRecordPage", "components": DOCUMENT["components"]},
            format_checker=FormatChecker(formats=["date-time", "uuid"]),
        )
        validator.validate(page)
        for field, value in (("project_id", page["items"][0]["id"]), ("details", {"credential": "private"})):
            invalid = copy.deepcopy(page)
            invalid["items"][0][field] = value
            self.assertTrue(list(validator.iter_errors(invalid)))
        invalid = copy.deepcopy(page)
        del invalid["items"][0]["project_id"]
        self.assertTrue(list(validator.iter_errors(invalid)))
        route = DOCUMENT["paths"]["/v1/tenant-audit-records"]["get"]
        self.assertEqual({p["name"] for p in route["parameters"]}, {"limit", "cursor"})
        self.assertTrue({"400", "401", "403", "404"}.issubset(route["responses"]))

    def test_audit_downloads_require_bounded_redacted_scope_and_digest(self):
        tenant = json.loads((ROOT / "sdk/typescript/test/fixtures/tenant-audit-page.json").read_text())["items"][0]
        for scope, path, project in [
            ("Tenant", "tenant-audit-records", None), ("Project", "audit-records", tenant["id"]),
        ]:
            endpoint = DOCUMENT["paths"][f"/v1/{path}/export"]["get"]
            params = {p["name"] for p in endpoint["parameters"] if p.get("required")}
            self.assertEqual(params, {"from", "until", "project_id"} if project else {"from", "until"})
            response = endpoint["responses"]["200"]
            self.assertIn("Content-Digest", response["headers"])
            name = f"{scope}AuditExport"
            self.assertEqual(response["content"]["application/json"]["schema"]["$ref"], f"#/components/schemas/{name}")
            validate = schema_validator(name)
            row = dict(tenant, project_id=project)
            batch = {
                "format": "knotsandbox.audit.v1", "tenant_id": row["tenant_id"], "project_id": project,
                "from": "2026-10-11T00:00:00Z", "from_id": None, "until": "2026-10-12T00:00:00Z",
                "items": [row], "record_count": 1, "next": None,
            }
            validate.validate(batch)
            boundary = {"from": row["occurred_at"], "from_id": row["request_id"]}
            validate.validate(dict(batch, next=boundary, items=[row]*100, record_count=100))
            for changes in ({"items": [dict(row, details={"secret": "hidden"})]}, {"items": [row]*101},
                            {"record_count": 101}, {"next": {"from": row["occurred_at"]}},
                            {"project_id": None if project else row["id"]}, {"format": "unknown"}):
                self.assertFalse(validate.is_valid({**batch, **changes}))

    def test_all_local_references_and_schema_syntax(self):
        self.assertEqual(DOCUMENT["openapi"], "3.1.0")
        for reference in references(DOCUMENT):
            with self.subTest(reference=reference):
                self.assertTrue(reference.startswith("#/"))
                target = DOCUMENT
                for part in reference[2:].split("/"):
                    target = target[part.replace("~1", "/").replace("~0", "~")]
                self.assertIsInstance(target, dict)
        for name, schema in SCHEMAS.items():
            with self.subTest(schema=name):
                Draft202012Validator.check_schema(schema)

    def test_recorded_example(self):
        VALIDATOR.validate(SECURITY)

    def test_unavailable_and_nullable_evidence(self):
        value = copy.deepcopy(SECURITY)
        policy = value["desired"]["security_policy"]
        policy.update(document_status="UNAVAILABLE", rules_sha256=None, profile=None)
        observation = value["observations"]
        observation["lifecycle"].update(observed_at=None, age_seconds=None, freshness="MISSING")
        observation["policy_object"].update(
            status="UNAVAILABLE", ledger_status=None, recorded_generation=None, observed_at=None
        )
        observation["launch_validation"].update(
            status="UNAVAILABLE", observed_at=None, generation=None,
            matches_current_launch=False, matches_current_cluster_epoch=False,
        )
        observation["node_authorization"].update(status="UNAVAILABLE", valid_until=None)
        for state in ("NONE", "REDACTED", "UNAVAILABLE"):
            with self.subTest(state=state):
                value["active_operation"].update(state=state, resource=None)
                VALIDATOR.validate(value)
        # A nullable error is required even when the operation has no error.
        value["active_operation"] = copy.deepcopy(SECURITY["active_operation"])
        value["active_operation"]["resource"]["error"] = None
        VALIDATOR.validate(value)

    def test_disclosure_and_unknown_guards(self):
        cases = []
        value = copy.deepcopy(SECURITY)
        value["desired"]["security_policy"]["rules"] = {"private": "not disclosed"}
        cases.append(("raw policy", value))
        value = copy.deepcopy(SECURITY)
        value["applied_policy"]["status"] = "APPLIED"
        cases.append(("invented applied evidence", value))
        value = copy.deepcopy(SECURITY)
        value["runtime_certification"] = "CERTIFIED"
        cases.append(("invented certification", value))
        value = copy.deepcopy(SECURITY)
        value["findings"] = ["free-form internal host detail"]
        cases.append(("unbounded finding", value))
        value = copy.deepcopy(SECURITY)
        del value["desired"]["security_policy"]["profile"]
        cases.append(("omitted nullable key", value))
        value = copy.deepcopy(SECURITY)
        value["observations"]["node_authorization"]["valid_until"] = "not a timestamp"
        cases.append(("invalid observation timestamp", value))
        for name, value in cases:
            with self.subTest(case=name):
                self.assertTrue(list(VALIDATOR.iter_errors(value)))

    def test_security_route_and_feature_reference(self):
        route = DOCUMENT["paths"]["/v1/instances/{id}/security"]["get"]
        self.assertEqual(route["operationId"], "getInstanceSecurity")
        schema = route["responses"]["200"]["content"]["application/json"]["schema"]
        self.assertEqual(schema["$ref"], "#/components/schemas/InstanceSecurity")
        feature = SCHEMAS["ApiFeatures"]
        self.assertIn("instance_security", feature["required"])
        self.assertEqual(feature["properties"]["instance_security"]["const"], True)

    def test_automation_capability_is_required_nullable_and_scoped_to_discovery(self):
        validator = Draft202012Validator(
            {"$ref": "#/components/schemas/Capabilities", "components": DOCUMENT["components"]},
            format_checker=FormatChecker(formats=["date-time", "uuid"]),
        )
        validator.validate(AUTOMATION_CAPABILITIES)
        disabled = copy.deepcopy(AUTOMATION_CAPABILITIES)
        disabled["automation"] = None
        disabled["api_features"]["scheduled_tasks"] = False
        disabled["api_features"]["event_automation"] = False
        disabled["api_features"]["automation_notifications"] = False
        validator.validate(disabled)
        del disabled["automation"]
        self.assertTrue(list(validator.iter_errors(disabled)))
        route = DOCUMENT["paths"]["/v1/capabilities"]["get"]
        self.assertEqual(route["operationId"], "getCapabilities")
        self.assertEqual(
            route["responses"]["200"]["content"]["application/json"]["schema"]["$ref"],
            "#/components/schemas/Capabilities",
        )

    def test_automation_discovery_actions_and_triggers_match_acceptance_schemas(self):
        contract = AUTOMATION_CAPABILITIES["automation"]
        for advertised, schema_name in (
            ("supported_actions", "AutomationAction"),
            ("supported_triggers", "AutomationTrigger"),
        ):
            implemented = {
                kind
                for branch in SCHEMAS[schema_name]["oneOf"]
                for kind in branch["properties"]["kind"]["enum"]
            }
            self.assertEqual(set(contract[advertised]), implemented)
            self.assertEqual(len(contract[advertised]), len(implemented))

    def test_automation_capability_rejects_invented_semantics_limits_and_disclosure(self):
        validator = Draft202012Validator(
            {"$ref": "#/components/schemas/AutomationCapability", "components": DOCUMENT["components"]}
        )
        original = AUTOMATION_CAPABILITIES["automation"]
        changes = [
            ("version", ("schema_version",), 2),
            ("invented action", ("supported_actions",), ["START", "STOP", "RESTART", "DELETE", "RENEW", "EXECUTE", "RESTORE"]),
            ("duplicate action", ("supported_actions",), ["START"] * 7),
            ("missing trigger", ("supported_triggers",), ["ONCE", "CRON_UTC"]),
            ("local clock", ("clock",), "LOCAL"),
            ("timezone conversion", ("time_zone",), "Asia/Shanghai"),
            ("six fields", ("cron", "field_count"), 6),
            ("cron union", ("cron", "day_of_month_and_week"), "UNION"),
            ("catchup bursts", ("missed_run_policy",), "CATCH_UP_ALL"),
            ("skip budget bypass", ("skipped_runs_consume_budget",), False),
            ("retrigger", ("known_automated_events_retrigger",), True),
            ("unknown replay", ("outcome_unknown_policy",), "RETRY_WITH_NEW_KEY"),
            ("runtime assertion", ("assurance",), "CERTIFIED"),
            ("run limit", ("limits", "run_budget", "maximum"), 10001),
            ("inclusive delegation minimum", ("limits", "delegation_lifetime_seconds", "exclusive_minimum"), 59),
            ("remaining quota", ("limits", "live_policies_per_project"), 0),
            ("private details", ("host_credentials",), {"private": "not disclosed"}),
        ]
        for name, path, replacement in changes:
            with self.subTest(case=name):
                value = copy.deepcopy(original)
                target = value
                for key in path[:-1]:
                    target = target[key]
                target[path[-1]] = replacement
                self.assertTrue(list(validator.iter_errors(value)))
        for field in SCHEMAS["AutomationCapability"]["required"]:
            with self.subTest(missing=field):
                value = copy.deepcopy(original)
                del value[field]
                self.assertTrue(list(validator.iter_errors(value)))

    def test_notification_resource_page_and_acknowledgement_receipt(self):
        def validate(name, value):
            Draft202012Validator(
                {"$ref": f"#/components/schemas/{name}", "components": DOCUMENT["components"]},
                format_checker=FormatChecker(formats=["date-time", "uuid"]),
            ).validate(value)

        for status in ("FAILED", "OUTCOME_UNKNOWN"):
            value = copy.deepcopy(AUTOMATION_NOTIFICATION)
            value["source_status"] = status
            validate("AutomationNotification", value)
        acknowledged = copy.deepcopy(AUTOMATION_NOTIFICATION)
        acknowledged.update(
            acknowledged_at="2026-10-11T00:02:00+00:00",
            acknowledged_by="00000000-0000-4000-8000-000000000007",
            version=2,
        )
        validate("AutomationNotification", acknowledged)
        validate("AutomationNotificationPage", {
            "items": [AUTOMATION_NOTIFICATION, acknowledged],
            "next_cursor": "signed-continuation",
            "cutoff": "2026-10-11T00:03:00Z",
        })
        validate("AutomationNotificationPage", {
            "items": [], "next_cursor": None, "cutoff": "2026-10-11T00:03:00Z",
        })
        validate("AutomationNotificationReceipt", {
            "resource": acknowledged, "idempotency_expires_at": "2026-10-18T00:02:00Z",
        })

    def test_notification_contract_excludes_payloads_and_invented_resolution(self):
        validator = Draft202012Validator(
            {"$ref": "#/components/schemas/AutomationNotification", "components": DOCUMENT["components"]},
            format_checker=FormatChecker(formats=["date-time", "uuid"]),
        )
        for field, replacement in (
            ("source_status", "SUCCEEDED"), ("source_status", "SKIPPED"),
            ("source_run_version", 0), ("version", 0),
            ("run_id", "not-a-uuid"), ("source_event_id", None),
            ("created_at", "2026-10-11T08:00:00+08:00"),
            ("acknowledged_at", "2026-10-11T08:00:00+08:00"),
            ("payload", {"command": "not disclosed"}),
            ("failure_code", "private internal detail"),
            ("issuer", "private issuer"), ("sub", "private identity"),
            ("resolved", True),
        ):
            with self.subTest(field=field, replacement=replacement):
                value = copy.deepcopy(AUTOMATION_NOTIFICATION)
                value[field] = replacement
                self.assertTrue(list(validator.iter_errors(value)))
        self.assertFalse(SCHEMAS["AutomationNotification"]["additionalProperties"])
        self.assertEqual(
            set(SCHEMAS["AutomationNotification"]["required"]),
            set(SCHEMAS["AutomationNotification"]["properties"]),
        )
        for field in SCHEMAS["AutomationNotification"]["required"]:
            with self.subTest(missing=field):
                value = copy.deepcopy(AUTOMATION_NOTIFICATION)
                del value[field]
                self.assertTrue(list(validator.iter_errors(value)))
        for name, value in (
            ("AutomationNotificationPage", {"items": [], "next_cursor": None}),
            ("AutomationNotificationReceipt", {
                "resource": AUTOMATION_NOTIFICATION,
                "idempotency_expires_at": "2026-10-18T00:02:00Z", "resolved": True,
            }),
        ):
            with self.subTest(schema=name):
                nested = Draft202012Validator(
                    {"$ref": f"#/components/schemas/{name}", "components": DOCUMENT["components"]}
                )
                self.assertTrue(list(nested.iter_errors(value)))

    def test_notification_routes_require_scoped_filters_and_original_precondition(self):
        paths = DOCUMENT["paths"]
        listing = paths["/v1/automation-notifications"]["get"]
        detail = paths["/v1/automation-notifications/{id}"]["get"]
        acknowledge = paths["/v1/automation-notifications/{id}/actions/acknowledge"]["post"]
        for route, operation, schema in (
            (listing, "listAutomationNotifications", "AutomationNotificationPage"),
            (detail, "getAutomationNotification", "AutomationNotification"),
            (acknowledge, "acknowledgeAutomationNotification", "AutomationNotificationReceipt"),
        ):
            with self.subTest(operation=operation):
                self.assertEqual(route["operationId"], operation)
                self.assertEqual(route["x-implementation-stage"], "formal-0042")
                self.assertEqual(
                    route["responses"]["200"]["content"]["application/json"]["schema"]["$ref"],
                    f"#/components/schemas/{schema}",
                )
        queries = {value["name"]: value for value in listing["parameters"]}
        self.assertEqual(set(queries), {"project_id", "instance_id", "limit", "cursor"})
        self.assertTrue(queries["project_id"]["required"])
        self.assertEqual(queries["project_id"]["schema"]["format"], "uuid")
        self.assertEqual(queries["limit"]["schema"], {"type": "integer", "minimum": 1, "maximum": 100})
        self.assertEqual(queries["cursor"]["schema"]["maxLength"], 2048)
        self.assertEqual(
            [value["$ref"] for value in acknowledge["parameters"]],
            ["#/components/parameters/IdempotencyKey", "#/components/parameters/AutomationNotificationIfMatch"],
        )
        for route in (detail, acknowledge):
            self.assertEqual(
                route["responses"]["200"]["headers"]["ETag"]["$ref"],
                "#/components/headers/AutomationNotificationETag",
            )
        self.assertTrue(acknowledge["requestBody"]["required"])
        body = acknowledge["requestBody"]["content"]["application/json"]["schema"]
        self.assertEqual(body["$ref"], "#/components/schemas/AutomationEmptyAction")
        empty = Draft202012Validator(SCHEMAS["AutomationEmptyAction"])
        empty.validate({})
        for invalid in (None, [], {"run_id": AUTOMATION_NOTIFICATION["run_id"]}, {"resolved": True}):
            self.assertTrue(list(empty.iter_errors(invalid)))
        self.assertTrue({"409", "410", "412", "428"}.issubset(acknowledge["responses"]))
        feature = SCHEMAS["ApiFeatures"]
        self.assertIn("automation_notifications", feature["required"])
        self.assertEqual(feature["properties"]["automation_notifications"]["type"], "boolean")


if __name__ == "__main__":
    unittest.main(verbosity=2)
