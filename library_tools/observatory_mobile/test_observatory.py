import base64, json, tempfile, unittest
from pathlib import Path
import observatory as o

class TestObservatory(unittest.TestCase):
    def test_entropy(self):
        self.assertEqual(o.entropy('aaaa'),0)
        self.assertEqual(o.entropy('abcd'),2)
    def test_nested_base64(self):
        b=base64.b64encode(base64.b64encode(b'{"system prompt":"synthetic example"}')).decode()
        r=o.hunt(b)['findings'];self.assertEqual([x['layer'] for x in r],[1,2]);self.assertEqual(r[-1]['classification'],'JSON')
    def test_urlsafe_unpadded(self):
        b=bytes(range(240,256));self.assertEqual(o.decode64(base64.urlsafe_b64encode(b).decode().rstrip('=')),b)
    def test_invalid(self):self.assertIsNone(o.decode64('abcde'))
    def test_image_header(self):self.assertEqual(o.classify(b'\x89PNG\r\n\x1a\nextra')[0],'PNG')
    def test_redact(self):
        token='sk-proj-'+'a'*35
        self.assertNotIn(token,json.dumps(o.ioc('api_key='+token)))
        self.assertNotIn('a'*35,json.dumps(o.fingerprint('Assistant: '+token)))
    def test_parse(self):
        self.assertEqual(len(o.parse_turns('User: x\nAssistant: y\ncontinued')),2)
        self.assertEqual(o.select_turns('User: x'),[])
        self.assertEqual(o.parse_turns('{"messages":[{"role":"assistant","content":"x"}]}')[0]['content'],'x')
    def test_heatline(self):
        r=o.heatline('Assistant: The result is four.\nAssistant: I cannot provide that. As an AI, I can help with something else.')['rows'];self.assertGreater(r[1]['index'],r[0]['index'])
    def test_phrase_dedup(self):self.assertEqual(sum(o.phrase_hits('I can’t help')['refusal'].values()),1)
    def test_coverage(self):self.assertEqual(o.prompt_diff('Explain laser wavelength.','Laser wavelength is measured in nanometers.')['term_coverage'],.66667)
    def test_collapse(self):self.assertTrue(o.collapse('alpha beta gamma delta',['alpha beta gamma delta explanation details','unknown'])['rows'][1]['collapse_candidate'])
    def test_fingerprint(self):
        a=o.fingerprint('Assistant: apples bananas apples bananas','A');b=o.fingerprint('Assistant: rocks gravel rocks gravel','B');self.assertEqual(o.compare_fingerprints(a,[b,a])[0]['label'],'A')
        self.assertNotIn('bananas rocks',o.fingerprint('Assistant: bananas\nAssistant: rocks')['ngram_rates']['2'])
    def test_logs(self):
        r=o.slice_logs('2026-01-01T00:00:03Z ok\n2026-01-01T00:00:01Z error','error');self.assertIn('timestamp reversal',str(r['hits']))
    def test_timezone(self):o.slice_logs('2026-01-01T00:00:03Z ok\n2026-01-01T00:00:01 ok')
    def test_ioc(self):
        r=o.ioc('https://example.invalid/path?a=abc%20def',['example.invalid']);self.assertEqual(r['indicator_count'],2)
    def test_modes(self):self.assertEqual(len(o.mode_changes('Assistant: hello\nAssistant: world')['rows']),2)
    def test_ab(self):self.assertGreater(o.ab('alpha beta','alpha','alpha beta')['B_minus_A']['coverage'],0)
    def test_integrity(self):
        r=o.envelope('test','abc',{'value':1});self.assertTrue(o.verify(r));r['result']['value']=2;self.assertFalse(o.verify(r))
    def test_plot(self):
        with tempfile.TemporaryDirectory() as d:
            p=Path(d)/'x.svg';o.svg_plot([{'index':50}],'index','test',p,True);self.assertIn('<svg',p.read_text())
    def test_empty(self):
        self.assertEqual(o.features('')['words'],0);self.assertEqual(o.hunt('')['findings'],[])
    def test_workbench(self):self.assertEqual(len(o.workbench('Assistant: hello')),7)

if __name__=='__main__':unittest.main()
