"""Static checks of the Windows suite runner, tools/windows/run-windows-all.ps1 (no PowerShell needed)."""

from pathlib import Path
import re
import unittest

ROOT = Path(__file__).resolve().parents[2]
RUNNER = ROOT / "tools/windows/run-windows-all.ps1"
TEXT = RUNNER.read_text(encoding="utf-8")
# One-line assignments such as $bin = 'test', '--locked', ... and $approval = '<test name>'.
DEFINITIONS = dict(re.findall(r"^\s*\$(\w+) = (.+)$", TEXT, re.M))
NAME = re.compile(r"'(\w+)'")


def expand(expression, depth=3):
    for _ in range(depth):
        expression = re.sub(r"\$(\w+)", lambda match: DEFINITIONS.get(match.group(1), match.group(0)), expression)
    return expression


def balanced(text, start):
    depth = 0
    for index in range(start, len(text)):
        depth += {"(": 1, ")": -1}.get(text[index], 0)
        if depth == 0:
            return text[start:index + 1]
    raise AssertionError(f"unbalanced parentheses at offset {start}")


def cargo_calls():
    """Each Invoke-Check cargo.exe argument list, with the runner's variables expanded."""
    calls = []
    for match in re.finditer(r"Invoke-Check cargo\.exe (\(|\$(\w+))", TEXT):
        expression = balanced(TEXT, match.start(1)) if match.group(1) == "(" else f"${match.group(2)}"
        calls.append(expand(expression))
    return calls


def passed_names():
    names = []
    for block in re.findall(r"-Pass @\(\n(.*?)\n\s*\)", TEXT, re.S):
        names += [line.strip() for line in block.splitlines() if line.strip()]
    names += re.findall(r"-Pass ('\w+'|\$\w+)", TEXT)
    return [NAME.fullmatch(expand(name).strip()).group(1) for name in names]


class RunnerTests(unittest.TestCase):
    def test_cargo_calls_with_several_test_binaries_run_every_binary(self):
        several = 0
        for call in cargo_calls():
            cargo_arguments = call.split("'--'")[0]
            if cargo_arguments.count("'--test'") > 1:
                several += 1
                self.assertIn("'--no-fail-fast'", cargo_arguments,
                              f"a failing binary would stop the rest of this call: {' '.join(call.split())}")
        self.assertGreaterEqual(several, 2, "expected at least two calls that name several test binaries")

    def test_setup_log_records_the_full_revision_for_collect(self):
        self.assertRegex(TEXT, r"\$revision = git rev-parse HEAD")
        self.assertRegex(TEXT, r'"revision=\$revision" \| Tee-Object -FilePath \$setupLog -Append')

    def test_suite_logs_and_summaries_share_the_setup_revision(self):
        body = TEXT.split("function Invoke-Suite", 1)[1].split("function Install-Sidecar", 1)[0]
        self.assertRegex(body, r'\$header = @\([\s\S]*"revision=\$revision"\s*\)')
        self.assertIn("Set-Content -LiteralPath $log -Value $header", body)
        self.assertIn("Set-Content -LiteralPath $summary -Value ($header +", body)
        not_run = TEXT[TEXT.index("foreach ($suite"):TEXT.index("whoami.exe /user")]
        self.assertIn('"revision=$revision"', not_run)

    def test_suite_log_records_command_exits_for_qualification(self):
        self.assertRegex(TEXT, r'Add-Content -LiteralPath \$log -Value "Exit \$code \| \$command"')

    def test_every_expected_result_names_a_nacre_test(self):
        functions = set()
        for path in (ROOT / "crates/nacre").rglob("*.rs"):
            functions.update(re.findall(r"\bfn (\w+)\s*\(", path.read_text(encoding="utf-8")))
        names = passed_names()
        self.assertIn("c07_reads_non_ascii_inventory_text_through_a_cp1252_stdin", names)
        missing = [name for name in names if name not in functions]
        self.assertEqual(missing, [], "the runner expects results for tests that do not exist")

    def test_checkout_is_found_from_either_copy(self):
        # The runner finds the checkout from its tracked location or from a staged copy at another
        # depth inside the checkout.
        self.assertNotIn("$repo = Split-Path -Parent $PSScriptRoot", TEXT)
        self.assertIn("Join-Path $repo 'ci/verify-windows.py'", TEXT)
        self.assertTrue((ROOT / "ci/verify-windows.py").is_file())


if __name__ == "__main__":
    unittest.main()
