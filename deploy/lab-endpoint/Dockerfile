# A disposable Ubuntu endpoint with the Wazuh agent, sshd and the Aegis active-response script.
FROM ubuntu:24.04
ARG WAZUH_VERSION=4.14.11
ENV DEBIAN_FRONTEND=noninteractive
RUN apt-get update && apt-get install -y --no-install-recommends curl gnupg ca-certificates lsb-release \
      openssh-server iptables python3 procps sudo rsyslog passwd \
 && curl -fsSL https://packages.wazuh.com/key/GPG-KEY-WAZUH | gpg --dearmor -o /usr/share/keyrings/wazuh.gpg \
 && echo "deb [signed-by=/usr/share/keyrings/wazuh.gpg] https://packages.wazuh.com/4.x/apt/ stable main" \
      > /etc/apt/sources.list.d/wazuh.list \
 && apt-get update && WAZUH_MANAGER=wazuh.manager WAZUH_AGENT_NAME=web-01 \
      apt-get install -y wazuh-agent=${WAZUH_VERSION}-1 \
 && rm -rf /var/lib/apt/lists/*
COPY --from=ar aegis-response /var/ossec/active-response/bin/aegis-response
RUN chown root:wazuh /var/ossec/active-response/bin/aegis-response \
 && chmod 750 /var/ossec/active-response/bin/aegis-response \
 && mkdir -p /run/sshd && echo 'PasswordAuthentication yes' >> /etc/ssh/sshd_config \
 && useradd -m -s /bin/bash deploy && echo 'deploy:Winter2026!' | chpasswd
# No CIS configuration scan: in a lab it raises dozens of findings, and each would cost an AI triage.
RUN sed -i '/<sca>/,/<\/sca>/ s#<enabled>yes</enabled>#<enabled>no</enabled>#' /var/ossec/etc/ossec.conf
# Read SSH, sudo and useradd events from /var/log/auth.log. The agent installer picks its log sources
# from what it finds at install time and can miss it inside a container image, so add it if absent.
RUN grep -q '<location>/var/log/auth.log</location>' /var/ossec/etc/ossec.conf || printf '%s\n' \
      '<ossec_config>' '  <localfile>' '    <log_format>syslog</log_format>' \
      '    <location>/var/log/auth.log</location>' '  </localfile>' '</ossec_config>' >> /var/ossec/etc/ossec.conf
# Watch the usual persistence locations in real time.
RUN sed -i 's#<directories>/etc,/usr/bin,/usr/sbin</directories>#<directories realtime="yes">/etc,/usr/bin,/usr/sbin</directories>\n    <directories realtime="yes">/tmp,/var/tmp</directories>#' /var/ossec/etc/ossec.conf
COPY entrypoint.sh /entrypoint.sh
RUN chmod +x /entrypoint.sh
ENTRYPOINT ["/entrypoint.sh"]
