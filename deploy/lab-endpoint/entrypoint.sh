#!/bin/bash
# rsyslog writes /var/log/auth.log, which the Wazuh agent reads.
rsyslogd
/usr/sbin/sshd
# The agent sends this password when it enrolls. Passed in at run time, so it is never stored in the image.
if [[ -s /run/aegis-enrollment/authd.pass ]]; then
  install -o root -g wazuh -m 640 /run/aegis-enrollment/authd.pass /var/ossec/etc/authd.pass
fi
/var/ossec/bin/wazuh-control start
tail -F /var/ossec/logs/ossec.log
