"""Offline tests for metadata graph construction, separate from pip's network resolution."""
import unittest
from resolve import graph


def package(name, version='1.0', requires=()):
    return dict(metadata=dict(name=name, version=version, requires_dist=list(requires)),
                is_direct=False, download_info=dict(url=f'https://files.pythonhosted.org/{name}.whl'))


def report(*packages):
    return dict(version='1', pip_version='26.3', install=list(packages))


class GraphTests(unittest.TestCase):
    def test_transitive_edges_markers_extras_and_cycles(self):
        data = report(package('App', requires=['child[security]>=1', 'windows; sys_platform == "win32"']),
                      package('child', requires=['crypto; extra == "security"', 'app>=1']), package('crypto'))
        result = graph(data, {'app': '1.0'})
        self.assertEqual([('app', 'child'), ('child', 'app'), ('child', 'crypto')], result['edges'])
        self.assertEqual([True, False, False], [p['requested'] for p in result['packages']])

    def test_incomplete_mismatched_and_unreachable_results_fail(self):
        for data in [report(), report(package('app', '2')), report(package('app', requires=['missing'])),
                     report(package('app'), package('orphan')), report(package('app'), package('APP')),
                     report(package('app', requires=['app>=2']))]:
            with self.subTest(data=data), self.assertRaises(ValueError):
                graph(data, {'app': '1'})

    def test_direct_urls_source_archives_and_unknown_schemas_fail(self):
        for url in ['https://example.com/a.whl', 'file:///input/a.whl',
                    'https://files.pythonhosted.org/a.tar.gz']:
            item = package('app')
            item['download_info']['url'] = url
            with self.subTest(url=url), self.assertRaises(ValueError):
                graph(report(item), {'app': '1'})
        item = package('app'); item['is_direct'] = True
        with self.assertRaises(ValueError):
            graph(report(item), {'app': '1'})
        with self.assertRaises(ValueError):
            graph({**report(package('app')), 'version': '2'}, {'app': '1'})


if __name__ == '__main__':
    unittest.main()
