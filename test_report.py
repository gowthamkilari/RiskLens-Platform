import unittest
from report import demo, render

class ReportTests(unittest.TestCase):
    def test_demo(self):
        d=demo(); self.assertEqual(sum(map(sum,d['risk']['heatmap_inherent']['cells'])),2)
        self.assertIn('Synthetic demonstration',render(d))
    def test_escape(self):
        d=demo(); d['risks'][0]['title']='<script>alert(1)</script>'
        self.assertNotIn('<script>',render(d)); self.assertIn('&lt;script&gt;',render(d))
    def test_closed_excluded(self):
        d=demo(); d['risks'][0]['status']='closed'
        self.assertNotIn('Duplicate supplier payments',render(d))
    def test_empty(self):
        d=demo(); d['risks']=[]; self.assertIn('Prioritized risk register',render(d))
    def test_actions(self):
        self.assertIn('Escalate for treatment',render(demo()))

if __name__=='__main__': unittest.main()
