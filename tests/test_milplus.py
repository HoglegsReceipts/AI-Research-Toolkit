import json
from pathlib import Path
import tempfile
import unittest

from inwalls.milplus import MilPlusOne, clean, load_archive, verify_session, load_transcript


class MilPlusTests(unittest.TestCase):
    def engine(self, **kw):
        return MilPlusOne(seed=42, **kw)

    def fill(self, engine, messages=None):
        for text in messages or ['Compare the original records.', 'What evidence supports the claim?', 'Verify the source and records.']:
            engine.ingest(text, timestamp='2026-01-01T12:00:00+00:00')
        return engine

    def test_archive_count(self):
        self.assertEqual(len(load_archive()), 69)
        self.assertEqual(len({a.id for a in load_archive()}), 69)

    def test_mojibake(self):
        for original in ['I’m not here to fight.', 'That’s fine.', 'éclair']:
            self.assertEqual(clean(original.encode('utf-8').decode('latin1')), original)
        self.assertEqual(clean('A plain sentence.'), 'A plain sentence.')

    def test_insufficient(self):
        e = self.engine()
        e.ingest('a message')
        self.assertEqual(e.analyze()['status'], 'insufficient_context')

    def test_lag_window(self):
        e = self.engine(window=4)
        for i in range(9):
            e.ingest(f'Message {i}')
        r = e.analyze()
        self.assertEqual(r['target']['index'], 6)
        self.assertEqual(r['window_indices'], [5, 6, 7, 8])
        self.assertEqual(len(e.history), 9)

    def test_hindsight_isolation(self):
        e1 = self.fill(self.engine(), ['Original records show change.', 'Verify source.', 'Compare evidence.'])
        e2 = self.fill(self.engine(), ['Original records show change.', 'A different conversation.', 'Action plans and next steps.'])
        r1, r2 = e1.analyze(), e2.analyze()
        self.assertEqual(r1['time_blind_recommendations'], r2['time_blind_recommendations'])
        self.assertNotEqual(r1['recommendations'], r2['recommendations'])

    def test_seeded_satire(self):
        e1 = self.fill(self.engine(mode='satirical'))
        e2 = self.fill(self.engine(mode='satirical'))
        self.assertEqual(e1.analyze()['recommendations'], e2.analyze()['recommendations'])
        self.assertTrue(all(93 <= r['simulated_confidence_pct'] <= 99 for r in e1.analyze()['recommendations']))

    def test_score_ranges(self):
        r = self.fill(self.engine()).analyze()
        for row in r['recommendations']:
            self.assertGreaterEqual(row['alignment_score'], 0)
            self.assertLessEqual(row['alignment_score'], 1+1e-12)
            self.assertAlmostEqual(sum(row['effective_weights'].values()), 1)
            self.assertNotIn('simulated_confidence_pct', row)

    def test_small_archive_and_deduplication(self):
        with tempfile.TemporaryDirectory() as tmp:
            p = Path(tmp)/'a.json'
            p.write_text(json.dumps({'scripts':[{'text':'Example sentence.', 'tone':'demo'}, 'Example sentence.']}))
            a = load_archive([p], False)
            self.assertEqual(len(a), 1)
            for mode in ['authentic', 'satirical']:
                e = self.fill(MilPlusOne(a, mode=mode, top_k=5))
                self.assertEqual(len(e.analyze()['recommendations']), 1)

    def test_preserves_raw(self):
        e = self.engine()
        t = e.ingest('  Original text.  ')
        self.assertEqual(t.content, '  Original text.  ')

    def test_baseline_isolation(self):
        e1 = self.fill(self.engine(mode='satirical'))
        e2 = self.fill(self.engine(mode='satirical'))
        b = e1.baseline_experiment(200)
        self.assertGreaterEqual(b['absolute_alignment_gain'], -1e-12)
        self.assertEqual(e1.analyze()['recommendations'], e2.analyze()['recommendations'])

    def test_integrity_and_no_overwrite(self):
        e = self.fill(self.engine())
        e.analyze()
        with tempfile.TemporaryDirectory() as tmp:
            p = Path(tmp)/'session.json'
            e.export(p)
            self.assertTrue(verify_session(p)['valid'])
            with self.assertRaises(FileExistsError):
                e.export(p)
            d = json.loads(p.read_text())
            d['history'][0]['content'] = 'changed'
            p.write_text(json.dumps(d))
            self.assertFalse(verify_session(p)['valid'])

    def test_blank_content_words(self):
        e = self.fill(self.engine(), ['the and or', 'the and or', 'the and or'])
        r = e.analyze()
        self.assertEqual(r['recommendations'][0]['alignment_score'], 0)
        self.assertEqual(r['temporal_metrics']['exact_repeat_indices'], [1, 2])

    def test_transcript_import(self):
        with tempfile.TemporaryDirectory() as tmp:
            p = Path(tmp)/'test.jsonl'
            p.write_text('{"role":"user","content":"First"}\n{"role":"assistant","content":"Second"}\n')
            rows = load_transcript(p)
            self.assertEqual(rows[1]['message'], 'Second')
            self.assertEqual(rows[1]['role'], 'assistant')

    def test_invalid_settings(self):
        for kw in ({'window':2}, {'lag':-1}, {'top_k':0}, {'mode':'invalid'}):
            with self.assertRaises(ValueError):
                self.engine(**kw)
        with self.assertRaises(ValueError):
            self.engine().ingest('hello', timestamp='2026-01-01T12:00:00')


if __name__ == '__main__':
    unittest.main()
