// SPDX-FileCopyrightText: 2026 The Portitor contributors
// SPDX-License-Identifier: AGPL-3.0-or-later

// The application protocols a rule can match (the YANG typedef
// application, fwconfig.Applications), as Suricata identifies them.
export const applications = [
  { value: 'tls', label: 'TLS (HTTPS and other TLS)' },
  { value: 'http', label: 'HTTP/1' },
  { value: 'http2', label: 'HTTP/2 (cleartext)' },
  { value: 'quic', label: 'QUIC' },
  { value: 'dns', label: 'DNS' },
  { value: 'ssh', label: 'SSH' },
  { value: 'rdp', label: 'RDP' },
  { value: 'rfb', label: 'VNC (RFB)' },
  { value: 'telnet', label: 'Telnet' },
  { value: 'smtp', label: 'SMTP' },
  { value: 'imap', label: 'IMAP' },
  { value: 'ftp', label: 'FTP' },
  { value: 'tftp', label: 'TFTP' },
  { value: 'smb', label: 'SMB' },
  { value: 'dcerpc', label: 'DCE/RPC' },
  { value: 'nfs', label: 'NFS' },
  { value: 'krb5', label: 'Kerberos' },
  { value: 'snmp', label: 'SNMP' },
  { value: 'sip', label: 'SIP' },
  { value: 'mqtt', label: 'MQTT' },
  { value: 'ntp', label: 'NTP' },
  { value: 'ike', label: 'IKE (IPsec)' },
  { value: 'pgsql', label: 'PostgreSQL' },
  { value: 'dhcp', label: 'DHCP' },
  { value: 'unknown', label: 'not identified' },
]

export const applicationLabel = (v) => applications.find((a) => a.value === v)?.label ?? v
