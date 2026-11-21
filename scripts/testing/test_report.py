import json
import hashlib
from pathlib import Path
import tempfile
import unittest
from report import browser, collect, input_paths, junit, mutation, xml


class ReportTests(unittest.TestCase):
    def setUp(self):
        self.temp = tempfile.TemporaryDirectory()
        self.root = Path(self.temp.name)
        self.addCleanup(self.temp.cleanup)

    def write(self, path, text):
        p = self.root / path
        p.parent.mkdir(parents=True, exist_ok=True)
        p.write_text(text, encoding='utf-8')
        return p

    def test_missing_or_empty_tests_never_pass(self):
        self.assertEqual('MISSING', junit(self.root)['status'])
        self.assertEqual('MISSING', browser(self.root / 'missing.json')['status'])
        self.assertEqual('MISSING', mutation(self.root / 'missing.xml')['status'])

    def test_junit_uses_cases_and_preserves_failures_and_skips(self):
        self.write('TEST-example.xml', '<testsuite tests="100"><testcase name="ok"/><testcase name="fail"><failure/></testcase><testcase name="skip"><skipped/></testcase></testsuite>')
        result = junit(self.root)
        self.assertEqual('FAIL', result['status'])
        self.assertEqual(dict(total=3, passed=1, failed=1, skipped=1), result['counts'])

    def test_dtd_is_rejected(self):
        p = self.write('test.xml', '<!DOCTYPE a [<!ENTITY x SYSTEM "file:///private">]><a>&x;</a>')
        with self.assertRaises(ValueError):
            xml(p)

    def test_mutation_score_reports_survivors_and_scope(self):
        p = self.write('mutations.xml', '<mutations><mutation detected="true" status="KILLED"/><mutation detected="false" status="SURVIVED"/></mutations>')
        result = mutation(p)
        self.assertEqual('FAIL', result['status'])
        self.assertEqual(50, result['detectedPercent'])
        self.assertEqual(1, result['counts']['SURVIVED'])
        self.assertEqual(3, len(result['scope']))

    def acceptance(self, title='criterion', observed='criterion', stale=False):
        self.write('frontend/acceptance-criteria.json', json.dumps(dict(criteria=[dict(id='CU-1', requirements='RF-1', criterion=title, title=title)], humanApproval=dict(status='PENDING', reviewer=None))))
        self.write('frontend/test-results/acceptance/results.json', json.dumps(dict(suites=[dict(specs=[dict(title=observed, tests=[dict(status='expected', results=[dict(status='passed')])])])], errors=[])))
        output = self.root / 'build/report'
        output.mkdir(parents=True)
        relative = 'frontend/acceptance-criteria.json'
        inputs = {relative: hashlib.sha256((self.root / relative).read_bytes()).hexdigest()}
        return collect(self.root, output, dict(requestedLevels=['acceptance'], sourceChanged=stale,
            sourceSha256=inputs, levels=dict(acceptance=dict(exitCode=0, seconds=1))))

    def test_technical_pass_does_not_approve_a_user(self):
        result = self.acceptance()
        self.assertEqual('PASS', result['technicalStatus'])
        self.assertEqual('PENDING', result['acceptance']['humanApproval']['status'])
        self.assertFalse(result['complete'])

    def test_missing_criterion_fails_even_when_browser_checks_pass(self):
        self.assertEqual('FAIL', self.acceptance(observed='unrelated')['technicalStatus'])

    def test_changed_sources_invalidate_results(self):
        self.assertEqual('FAIL', self.acceptance(stale=True)['technicalStatus'])

    def test_html_escapes_generated_names(self):
        self.acceptance(title='<script>alert(1)</script>', observed='<script>alert(1)</script>')
        text = (self.root / 'build/report/index.html').read_text(encoding='utf-8')
        self.assertNotIn('<script>', text)
        self.assertIn('&lt;script&gt;', text)

    def unit_report(self):
        source = self.write('backend/pom.xml', '<project/>')
        criteria = dict(criteria=[], humanApproval=dict(status='PENDING'))
        self.write('frontend/acceptance-criteria.json', json.dumps(criteria))
        self.write('backend/target/test-reports/unit/TEST-one.xml', '<testsuite><testcase name="one"/></testsuite>')
        run = dict(requestedLevels=['unit'], levels={'unit':dict(exitCode=0, seconds=1)},
                   sourceSha256={p:hashlib.sha256((self.root / p).read_bytes()).hexdigest() for p in input_paths(self.root)})
        output = self.root / 'report'; output.mkdir()
        self.assertEqual('PASS', collect(self.root, output, run)['technicalStatus'])
        return source, output, run

    def test_regenerating_a_report_after_product_changes_does_not_reuse_green_results(self):
        source, output, run = self.unit_report()
        source.write_text('<changed/>', encoding='utf-8')
        result = collect(self.root, output, run)
        self.assertEqual('STALE', result['freshness']['status'])
        self.assertEqual('FAIL', result['technicalStatus'])

    def test_new_inputs_invalidate_previously_green_results(self):
        _, output, run = self.unit_report()
        for relative in ['backend/src/main/java/New.java', 'frontend/src/New.tsx', 'frontend/tests/new.spec.ts',
                         'fixtures/new/requirements.txt', 'infra/new/config.yml', '.github/workflows/new.yml']:
            with self.subTest(path=relative):
                source = self.write(relative, 'new untested input')
                result = collect(self.root, output, run)
                self.assertEqual('STALE', result['freshness']['status'])
                self.assertEqual([relative], result['freshness']['changedInputs'])
                self.assertEqual('FAIL', result['technicalStatus'])
                source.unlink()


if __name__ == '__main__':
    unittest.main()
