# Copyright VyOS maintainers and contributors <maintainers@vyos.io>
#
# This program is free software; you can redistribute it and/or modify
# it under the terms of the GNU General Public License version 2 or later as
# published by the Free Software Foundation.
#
# This program is distributed in the hope that it will be useful,
# but WITHOUT ANY WARRANTY; without even the implied warranty of
# MERCHANTABILITY or FITNESS FOR A PARTICULAR PURPOSE.  See the
# GNU General Public License for more details.
#
# You should have received a copy of the GNU General Public License
# along with this program.  If not, see <http://www.gnu.org/licenses/>.

import os
import unittest
from subprocess import CalledProcessError, CompletedProcess
from unittest.mock import patch

from vyos.opmode import Error

from helper import prepare_module

dns = prepare_module(
    os.path.join(os.path.dirname(__file__), '../op_mode/dns.py'), 'dns'
)


class TestDNSForwardingStatistics(unittest.TestCase):
    def setUp(self):
        config = self.enterContext(patch.object(dns, 'ConfigTreeQuery'))
        config.return_value.exists.return_value = True
        self.enterContext(patch.object(dns.os, 'geteuid', return_value=1000))

    @patch('subprocess.run')
    def test_statistics_use_the_privileged_control_socket(self, run):
        run.side_effect = [
            CompletedProcess([], 0, 'cache-entries\t27\n', ''),
            CompletedProcess([], 0, '2048\n', ''),
        ]
        self.assertEqual(dns.show_forwarding_statistics(raw=True),
                         {'cache-entries': '27', 'cache-size': '2.00 kbytes'})
        prefix = ['sudo', '-n', '/usr/bin/rec_control', '--config-dir=/run/pdns-recursor']
        self.assertEqual([call.args[0] for call in run.call_args_list],
                         [prefix + ['get-all'], prefix + ['get', 'cache-bytes']])

    @patch('subprocess.run')
    def test_control_error_includes_native_stderr(self, run):
        run.side_effect = CalledProcessError(1, [], stderr='Unable to connect: Connection refused\n')
        with self.assertRaisesRegex(Error, 'Connection refused'):
            dns.show_forwarding_statistics(raw=True)


if __name__ == '__main__':
    unittest.main()
