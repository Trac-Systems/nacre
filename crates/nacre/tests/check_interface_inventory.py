"""Compare the compiled Rust export with the independent inventory declarations."""

from collections import Counter
import json
import os
from pathlib import Path
import subprocess
import sys
import unittest
from xml.etree import ElementTree

from reference.py.tests.interface_inventory import (
    ACTION_BATCH_LIMITS,
    ALIASES,
    CONTROLS,
    DIRECT_DISCLOSURE_TAGS,
    DISCLOSURE_TAGS,
    ERROR_CODES,
    LOCAL_ENTRIES,
    MCP_RESOURCES,
    OPERATIONS,
    PRIVATE_TERMINAL_OPERATIONS,
    PRIVATE_TERMINAL_TAGS,
    SCHEMAS,
    TRAINING_ACTION_TAGS,
    UNIQUE_TRANSFER_ROLE,
    Alias,
    Control,
    Field,
    LocalEntry,
    Operation,
    assert_binding_parity,
)


class InventoryParity(unittest.TestCase):
    @unittest.skipUnless(os.name == "nt" and len(sys.argv) > 1, "requires the Windows executable")
    def test_application_manifest_is_embedded(self):
        import ctypes
        from ctypes import wintypes

        kernel = ctypes.WinDLL("kernel32", use_last_error=True)
        kernel.LoadLibraryExW.argtypes = [wintypes.LPCWSTR, wintypes.HANDLE, wintypes.DWORD]
        kernel.LoadLibraryExW.restype = wintypes.HMODULE
        kernel.FindResourceW.argtypes = [wintypes.HMODULE, ctypes.c_void_p, ctypes.c_void_p]
        kernel.FindResourceW.restype = wintypes.HANDLE
        kernel.SizeofResource.argtypes = [wintypes.HMODULE, wintypes.HANDLE]
        kernel.SizeofResource.restype = wintypes.DWORD
        kernel.LoadResource.argtypes = [wintypes.HMODULE, wintypes.HANDLE]
        kernel.LoadResource.restype = wintypes.HANDLE
        kernel.LockResource.argtypes = [wintypes.HANDLE]
        kernel.LockResource.restype = ctypes.c_void_p
        kernel.FreeLibrary.argtypes = [wintypes.HMODULE]
        kernel.FreeLibrary.restype = wintypes.BOOL

        # Map the compiled file as a resource without running its code.
        module = kernel.LoadLibraryExW(binary, None, 2 | 32)
        self.assertTrue(module, ctypes.get_last_error())
        try:
            manifest = kernel.FindResourceW(module, 1, 24)  # CREATEPROCESS_MANIFEST_RESOURCE_ID, RT_MANIFEST
            self.assertTrue(manifest, ctypes.get_last_error())
            size = kernel.SizeofResource(module, manifest)
            self.assertGreater(size, 0)
            resource = kernel.LoadResource(module, manifest)
            self.assertTrue(resource, ctypes.get_last_error())
            data = kernel.LockResource(resource)
            self.assertTrue(data)
            tree = ElementTree.fromstring(ctypes.string_at(data, size).rstrip(b"\0"))
            self.assertEqual(tree.findtext(".//{http://schemas.microsoft.com/SMI/2016/WindowsSettings}longPathAware"),
                             "true")
        finally:
            self.assertTrue(kernel.FreeLibrary(module))

    def fields(self, row, binding):
        schema = row["input"]
        self.assertEqual(schema["type"], "object")
        self.assertIs(schema["additional_properties"], False)
        result = []
        for field in schema["fields"]:
            self.assertIsInstance(field["required"], bool)
            parsed = Field(field["name"], field["schema"], field["required"])
            if binding == "cli":
                self.assertEqual(field["cli_flag"], parsed.cli_flag)
            else:
                self.assertNotIn("cli_flag", field)
            result.append(parsed)
        self.assertEqual(len(result), len({field.name for field in result}))
        return tuple(result)

    def operation(self, row, binding):
        self.assertEqual(tuple(row["errors"]), ERROR_CODES)
        self.assertIs(row["job"], row["job_result"] is not None)
        self.assertIs(row["stored_collection"], (row["job_result"] or "").startswith("Page<"))
        self.assertIsInstance(row["handler_registered"], bool)
        guard = "human-action-required" if row["human_guarded"] and binding != "cli" else None
        self.assertEqual(row["guard_error"], guard)
        if binding == "cli":
            self.assertIs(row["private_terminal"],
                          row["action_tag"] in PRIVATE_TERMINAL_TAGS
                          or row["name"] in PRIVATE_TERMINAL_OPERATIONS)
        else:
            self.assertNotIn("private_terminal", row)
        if row["job"]:
            self.assertEqual(row["result"], "Job")
        return Operation(
            name=row["name"],
            role=row["role"],
            fields=self.fields(row, binding),
            result=row["result"],
            money_sensitive=row["money_sensitive"],
            human_guarded=row["human_guarded"],
            job_result=row["job_result"],
            action_tag=row["action_tag"],
            disclosure_tags=tuple(row["disclosure_tags"]),
        )

    def control(self, row):
        return Control(
            row["spelling"], row["credential"], self.fields(row, "http"),
            row["result"], row["sets_session_cookie"],
        )

    def local(self, row, binding):
        self.assertEqual(row["result"], row[f"{binding}_result"])
        return LocalEntry(
            row["cli_name"], row["role"], self.fields(row, binding),
            row["cli_result"], row["authority"], row["mcp_name"],
            row["mcp_result"], row["mcp_operation"], tuple(row["disclosure_tags"]),
        )

    def test_response_envelope(self):
        self.assertEqual(inventory["response_envelope"],
                         "{ok:true,data:Result} or "
                         "{ok:false,error:{code:Code,message:Text,hint:Text,deadline:Deadline|null}}")

    def test_dictionary_bounds_and_actions(self):
        self.assertEqual(inventory["version"], 1)
        self.assertEqual(inventory["schemas"], dict(SCHEMAS))
        self.assertEqual(tuple(inventory["errors"]), ERROR_CODES)
        self.assertEqual(inventory["enum_values"], {
            "ApprovalSummary.state": ["pending", "approved", "used", "denied", "expired", "stale"],
            "ArchiveCheck.mode": ["sample", "all"],
            "Completion.finish_reason": ["tool_calls", "stop", "length"],
            "Export.codec": ["safetensors", "gguf", "fp8"],
            "Message.role": ["system", "user", "assistant", "tool"],
            "Progress.state": ["queued", "running", "paused", "complete", "failed", "cancelled"],
            "SignalClose.outcome": ["continued", "locked-in", "timed-out", "superseded"],
            "SignalClose.principal": ["refund", "burn"],
            "SignalLive.status": ["defined", "started", "locked-in"],
            "SignalReceipt.outcome": ["active", "failed", "rejected", "timed-out", "superseded"],
            "WorkStatus.mode": ["full", "cache", "skipped"],
            "verify/block.check": ["sample", "all"],
            "work/check-trial.backend": ["auto", "cpu", "metal", "cuda"],
        })
        self.assertEqual(inventory["ref_owner_versions"], {
            "Checkpoint": 2, "SnapshotIndex": 2, "BalanceProof": 2, "TxProof": 3,
            "ReceiptProof": 3, "Ancestry": 7, "ItemDispute": 3,
        })
        self.assertEqual(inventory["bounds"], {
            "json_bytes": 16777216, "json_depth": 32, "text_bytes": 4096,
            "label_bytes": 128, "hash_hex_chars": 64, "template_fanout": 4096,
            "template_depth": 16, "template_arguments": 128, "f32_settings_bytes": 0,
            "submit_lanes": 16, "page": {"min": 1, "default": 20, "max": 100},
            "read_bytes": {"min": 1, "max": 1048576}, "active_jobs": 16,
            "retained_jobs": 1024, "ticket_seconds": 120, "session_seconds": 28800,
        })
        self.assertEqual(inventory["actions"], {
            "disclosure_tags": list(DISCLOSURE_TAGS),
            "unique_transfer_role": UNIQUE_TRANSFER_ROLE,
            "batch_limits": list(ACTION_BATCH_LIMITS),
        })

    def test_binding_exports(self):
        registries = inventory["registries"]
        self.assertEqual(set(registries), {"cli", "http", "mcp"})
        self.assertEqual(registries["http"]["method"], "POST")
        self.assertEqual(tuple(registries["mcp"]["resources"]), MCP_RESOURCES)
        # Derive the totals from the independent inventory declarations.
        self.assertEqual(len(registries["cli"]["aliases"]), len(ALIASES))
        self.assertEqual(len(registries["cli"]["local_entries"]), len(LOCAL_ENTRIES))
        self.assertEqual(len(registries["http"]["controls"]), len(CONTROLS))
        self.assertEqual(len(registries["mcp"]["launchers"]),
                         sum(entry.mcp_name is not None for entry in LOCAL_ENTRIES))
        names = {row.name for row in OPERATIONS}
        self.assertEqual(len(names), len(OPERATIONS))

        coverage = {}
        for binding, registry in registries.items():
            with self.subTest(binding=binding):
                rows = registry["operations"]
                entries = [(row["spelling"], self.operation(row, binding)) for row in rows]
                self.assertEqual(len(entries), len(OPERATIONS))
                self.assertEqual(len({name for name, _ in entries}), len(OPERATIONS))
                self.assertEqual({row.name for _, row in entries}, names)
                self.assertEqual(Counter(row.role for _, row in entries),
                                 Counter(row.role for row in OPERATIONS))
                self.assertEqual(sum(row.money_sensitive for _, row in entries),
                                 sum(row.money_sensitive for row in OPERATIONS))
                self.assertEqual(sum(row.human_guarded for _, row in entries),
                                 sum(row.human_guarded for row in OPERATIONS))
                self.assertEqual(sum(row["job"] for row in rows),
                                 sum(row.job_result is not None for row in OPERATIONS))
                self.assertEqual({row["name"] for row in rows if row["stored_collection"]},
                                 {"model/diff", "model/slices-preview", "work/probes",
                                  "work/agent-start", "compute/benchmark", "work/check-trial"})
                training_tags = {row["name"]: row["training_action_tag"] for row in rows
                                 if row["training_action_tag"] is not None}
                self.assertEqual(training_tags, dict(TRAINING_ACTION_TAGS))
                tagged = [row for _, row in entries if row.action_tag is not None]
                self.assertEqual([row.action_tag for row in tagged],
                                 [*range(44), *range(50, 54), *range(55, 60)])
                self.assertEqual(
                    tuple(row.action_tag for row in tagged if Field("disclose", "true", True) in row.fields),
                    DIRECT_DISCLOSURE_TAGS,
                )
                coverage[binding] = {row["name"]: row["handler_registered"] for row in rows}

                if binding == "cli":
                    entries += [(row["spelling"], Alias(row["spelling"], row["operation"]))
                                for row in registry["aliases"]]
                    entries += [(row["spelling"], self.local(row, binding))
                                for row in registry["local_entries"]]
                elif binding == "http":
                    entries += [(row["spelling"], self.control(row)) for row in registry["controls"]]
                else:
                    entries += [(row["spelling"], self.local(row, binding))
                                for row in registry["launchers"]]
                assert_binding_parity(binding, entries)

        self.assertEqual(coverage["cli"], coverage["http"])
        self.assertEqual(coverage["http"], coverage["mcp"])

    # Both platforms register the same owners, so the recorded
    # production routes are the registered set on Windows as well.
    def test_foreground_route_expectations(self):
        path = (Path("crates/nacre/tests/ops_matrix") / "production_routes.tsv")
        pairs = [tuple(line.split("\t")) for line in path.read_text(encoding="utf-8").splitlines()]
        self.assertEqual(len(set(pairs)), len(pairs))
        expected = {name for name, _ in pairs}
        for binding, registry in inventory["registries"].items():
            with self.subTest(binding=binding):
                owners = {row["name"]: row for row in registry["operations"]
                          if row["handler_registered"]}
                self.assertEqual(expected, set(owners))
                for name, result in pairs:
                    # job:<code> is a job that starts, then fails with code.
                    if result.startswith("job:"):
                        self.assertIs(owners[name]["job"], True, name)
                        self.assertIn(result[len("job:"):], ERROR_CODES, name)
                    elif result in ("ok", "job", "follow"):
                        self.assertIs(owners[name]["job"], result != "ok", name)
                        self.assertIs(owners[name]["human_guarded"], False, name)
                    else:
                        self.assertIn(result, ERROR_CODES, name)


if __name__ == "__main__":
    if len(sys.argv) > 1:
        binary = sys.argv.pop()
        output = subprocess.check_output([binary, "interface", "inventory", "--json"])
        if output != subprocess.check_output([binary, "--json", "interface", "inventory"]):
            raise AssertionError("inventory bytes changed between invocations")
        document = json.loads(output)
    else:
        # Read bytes: a piped text stdin uses the active Windows ANSI code page,
        # which garbles the inventory's UTF-8 text.
        document = json.loads(sys.stdin.buffer.read())
    if set(document) != {"ok", "data"} or document["ok"] is not True:
        raise AssertionError("expected a successful JSON envelope")
    inventory = document["data"]
    unittest.main()
