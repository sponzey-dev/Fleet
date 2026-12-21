"""The load client must preserve TLS, bounded bodies and POST ambiguity."""
from pathlib import Path
import sys
import unittest
from unittest.mock import patch, Mock
sys.path.insert(0, str(Path(__file__).parent))
from fleet_load.client import Client
from fleet_load.contract import ContractError


class ClientTests(unittest.TestCase):
    def test_rejects_insecure_foreign_and_credential_origins(self):
        for origin in ('http://localhost:443', 'https://user:secret@localhost',
                       'https://example.com', 'https://localhost/path', 'https://localhost?q=1'):
            with self.assertRaises(ContractError):
                Client(origin, 'unused', 1, [])

    @patch('fleet_load.client.ssl.create_default_context')
    @patch('fleet_load.client.http.client.HTTPSConnection')
    def test_failed_post_is_recorded_once_and_never_retried(self, connection, tls):
        response = Mock(status=503)
        response.read.return_value = b'{}'
        connection.return_value.getresponse.return_value = response
        samples = []
        client = Client('https://localhost:443', 'fixture-ca', 1, samples)
        with self.assertRaises(ContractError):
            client.request('POST', '/api/jobs/command', {'job_id': 'stable'})
        self.assertEqual(connection.return_value.request.call_count, 1)
        self.assertEqual(len(samples), 1)
        self.assertFalse(samples[0]['ok'])
        self.assertNotIn('body', samples[0])
        tls.assert_called_once_with(cafile='fixture-ca')

    @patch('fleet_load.client.ssl.create_default_context')
    @patch('fleet_load.client.http.client.HTTPSConnection')
    def test_redirect_and_oversize_are_not_success(self, connection, tls):
        client = Client('https://localhost:443', 'fixture-ca', 1, [])
        for status, body in ((302, b'{}'), (200, b'x' * 2097153)):
            response = Mock(status=status)
            response.read.return_value = body
            connection.return_value.getresponse.return_value = response
            with self.assertRaises(ContractError):
                client.request('GET', '/api/agents')


if __name__ == '__main__':
    unittest.main()
