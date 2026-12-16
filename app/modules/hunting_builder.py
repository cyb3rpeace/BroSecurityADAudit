"""Fail-closed configuration compiler for Velociraptor offline baseline collectors.

Only reviewed built-in queries are emitted. JSON is valid YAML for config repack.
This module does not read environment variables, server config, or private keys.
"""
from __future__ import annotations
import hashlib
import json
import re
from datetime import datetime, timedelta, timezone

from app.modules.hunting_profiles import validate_profile

BASE_SUPPORTED = frozenset({'host', 'processes', 'network'})
SOURCE_LABELS = {
    'host': 'Host', 'processes': 'Processes', 'network': 'Network',
    'services': 'Services', 'tasks': 'Tasks', 'startup': 'Startup',
    'linux_services': 'LinuxServices', 'linux_crontab': 'LinuxCron', 'linux_suid': 'LinuxSuidSgid',
    'accounts': 'Accounts', 'security_events': 'SecurityEvents', 'powershell_events': 'PowerShellEvents',
    'defender_events': 'DefenderEvents', 'rdp_events': 'RDPEvents', 'wmi_persistence': 'WMIPersistence',
    'registry_run_keys': 'RegistryRunKeys', 'prefetch': 'Prefetch', 'amcache': 'Amcache',
    'lnk_jump_lists': 'LnkJumpLists', 'srum': 'SRUM', 'mft_usn': 'MftUsn',
}


def _security_query(start: str) -> str:
    """Keep audit events separate from ordinary process starts."""
    other = '^(4624|4625|4672|4697|4698|4699|4700|4701|4702|4720|4722|4724|4728|4732|4738|4740|4768|4769|4771|4776|5140|5145)$'
    interesting = (
        "EventData.CommandLine =~ '(?i)frombase64string|downloadstring|downloadfile|invoke-expression|invoke-webrequest|net\\.webclient|start-bitstransfer|-encodedcommand|(^|[^A-Za-z0-9])-enc[[:space:]]|(^|[^A-Za-z])iex([[:space:]]|\\()|(^|[^A-Za-z])iwr([[:space:]]|\\()' "
        "OR EventData.NewProcessName =~ '(?i)(^|[\\\\/])(temp|downloads|desktop|public)([\\\\/]|$)' "
        "OR (EventData.ParentProcessName =~ '(?i)(^|[\\\\/])(winword|excel|outlook|powerpnt|chrome|msedge|firefox|iexplore)\\.exe$' "
        "AND EventData.NewProcessName =~ '(?i)(^|[\\\\/])(powershell|pwsh|cmd|mshta|wscript|cscript|certutil|bitsadmin)\\.exe$')"
    )
    evtx = "Artifact.Windows.EventLogs.Evtx(EvtxGlob='C:/Windows/System32/winevt/Logs/Security.evtx', StartDate='%s', IDRegex='%s')"
    return (
        "SELECT * FROM chain("
        f"a={{SELECT * FROM {evtx % (start, other)} LIMIT 45000}},"
        f"b={{SELECT * FROM {evtx % (start, '^4688$')} WHERE {interesting} LIMIT 5000}}"
        ") LIMIT 50000"
    )


def _mft_query(start: str) -> str:
    """Executables changed inside the collection window, collected apart from the other sources."""
    exe = r"(?i)\.(exe|dll|scr|ps1|bat|cmd|vbs|js|hta|msi)$"
    return (
        "SELECT * FROM chain("
        f"a={{SELECT * FROM Artifact.Windows.NTFS.MFT(DateAfter='{start}', AllDrives=FALSE, MFTDrive='C:') WHERE NOT IsDir AND OSPath =~ '{exe}' LIMIT 25000}},"
        f"b={{SELECT * FROM Artifact.Windows.Forensics.Usn(DateAfter='{start}', AllDrives=FALSE) WHERE OSPath =~ '{exe}' LIMIT 25000}}"
        ") LIMIT 50000"
    )


def _reviewed_windows_queries(event_days: int) -> dict[str, tuple[str, str]]:
    """Queries checked against the installed Velociraptor artifact names and parameters."""
    start = (datetime.now(timezone.utc) - timedelta(days=event_days)).strftime('%Y-%m-%dT%H:%M:%SZ')
    def evtx(name: str, filename: str, ids: str, limit: int) -> tuple[str, str]:
        return name, (
            "SELECT * FROM Artifact.Windows.EventLogs.Evtx("
            f"EvtxGlob='C:/Windows/System32/winevt/Logs/{filename}', StartDate='{start}', IDRegex='{ids}') LIMIT {limit}"
        )
    return {
        'accounts': ('Accounts', 'SELECT * FROM Artifact.Windows.Sys.Users() LIMIT 2000'),
        'security_events': ('SecurityEvents', _security_query(start)),
        'powershell_events': evtx('PowerShellEvents', 'Microsoft-Windows-PowerShell%4Operational.evtx', '^(400|403|4103|4104|600|800)$', 25000),
        'defender_events': evtx('DefenderEvents', 'Microsoft-Windows-Windows Defender%4Operational.evtx', '.', 20000),
        'rdp_events': evtx('RDPEvents', 'Microsoft-Windows-TerminalServices-LocalSessionManager%4Operational.evtx', '^(21|22|23|24|25)$', 20000),
        'wmi_persistence': ('WMIPersistence', 'SELECT * FROM Artifact.Windows.Persistence.PermanentWMIEvents() LIMIT 5000'),
        'registry_run_keys': ('RegistryRunKeys', """SELECT * FROM chain(
a={SELECT OSPath, Data FROM glob(globs=['HKEY_LOCAL_MACHINE/Software/Microsoft/Windows/CurrentVersion/Run/*', 'HKEY_LOCAL_MACHINE/Software/Microsoft/Windows/CurrentVersion/RunOnce/*', 'HKEY_LOCAL_MACHINE/Software/WOW6432Node/Microsoft/Windows/CurrentVersion/Run/*'], accessor='reg')},
b={SELECT * FROM Artifact.Windows.Registry.NTUser(KeyGlob='Software/Microsoft/Windows/CurrentVersion/{Run,RunOnce}/**')}
) LIMIT 10000"""),
        'prefetch': ('Prefetch', f"SELECT * FROM Artifact.Windows.Forensics.Prefetch(dateAfter='{start}', IncludeFilesAccessed=FALSE) LIMIT 20000"),
        'amcache': ('Amcache', 'SELECT * FROM Artifact.Windows.Forensics.Amcache() LIMIT 20000'),
        'lnk_jump_lists': ('LnkJumpLists', f"""SELECT * FROM chain(
a={{SELECT * FROM Artifact.Windows.Forensics.Lnk(UploadLnk=FALSE, UploadTarget=FALSE) LIMIT 10000}},
b={{SELECT * FROM Artifact.Windows.Forensics.JumpLists() LIMIT 10000}}
) LIMIT 20000"""),
        'srum': ('SRUM', "SELECT TimeStamp, AppId, UserId, EndTime, DurationMS FROM parse_ese(file='C:/Windows/System32/sru/SRUDB.dat', accessor='auto', table='{5C8CF1C7-7257-4F13-B223-970EF5939312}') WHERE TimeStamp > timestamp(string='" + start + "') LIMIT 20000"),
        'mft_usn': ('MftUsn', _mft_query(start)),
    }
LINUX_QUERIES = {
    'linux_services': ('LinuxServices', "SELECT OSPath, Size, Mtime, read_file(filename=OSPath, length=65536) AS Content FROM glob(globs=['/etc/systemd/system/*.service', '/etc/systemd/system/*.timer', '/usr/lib/systemd/system/*.service', '/usr/lib/systemd/system/*.timer', '/lib/systemd/system/*.service', '/lib/systemd/system/*.timer']) WHERE Size < 1048576 LIMIT 1000"),
    'linux_crontab': ('LinuxCron', "SELECT OSPath, Size, Mtime, read_file(filename=OSPath, length=4000) AS Content FROM glob(globs=['/etc/crontab', '/etc/cron.d/*', '/etc/cron.hourly/*', '/etc/cron.daily/*', '/etc/cron.weekly/*', '/etc/cron.monthly/*']) WHERE Size < 1048576 LIMIT 500"),
    'linux_suid': ('LinuxSuidSgid', """SELECT * FROM chain(
a={SELECT * FROM Artifact.Linux.Sys.SUID(GlobExpression='/bin/**')},
b={SELECT * FROM Artifact.Linux.Sys.SUID(GlobExpression='/sbin/**')},
c={SELECT * FROM Artifact.Linux.Sys.SUID(GlobExpression='/usr/bin/**')},
d={SELECT * FROM Artifact.Linux.Sys.SUID(GlobExpression='/usr/sbin/**')},
e={SELECT * FROM Artifact.Linux.Sys.SUID(GlobExpression='/usr/local/bin/**')},
f={SELECT * FROM Artifact.Linux.Sys.SUID(GlobExpression='/usr/local/sbin/**')}
) LIMIT 10000"""),
}
PERSISTENCE_QUERIES = {
    'services': ('Services', '''SELECT Name, DisplayName, State, StartMode, Pid, PathName, UserAccount, ServiceDll
FROM Artifact.Windows.System.Services(Calculate_hashes=FALSE, CertificateInfo=FALSE)
LIMIT 10000'''),
    'tasks': ('Tasks', '''SELECT TaskName, Command, Arguments, UserId, RunLevel, LogonType, ComHandler, OSPath
FROM Artifact.Windows.System.TaskScheduler(AlsoUpload=FALSE, UploadCommands=FALSE)
LIMIT 10000'''),
    'startup': ('Startup', '''SELECT Name, OSPath, Details, Enabled
FROM Artifact.Windows.Sys.StartupItems(AlsoUpload=FALSE)
LIMIT 10000'''),
}
SUPPORTED = BASE_SUPPORTED | frozenset(PERSISTENCE_QUERIES) | frozenset(LINUX_QUERIES) | frozenset(SOURCE_LABELS)
QUERIES = {
    'host': ('Host', 'SELECT Hostname, Fqdn, OS, Platform, Architecture FROM info()'),
    'processes': ('Processes', 'SELECT Pid, Ppid, Name, Exe, Username FROM pslist() LIMIT 10000'),
    'network': ('Network', 'SELECT Pid, FamilyString, TypeString, Status, LocalIP, LocalPort, RemoteIP, RemotePort FROM netstat() LIMIT 20000'),
}


def certificate_info(pem: str):
    from cryptography import x509
    from cryptography.hazmat.primitives import hashes, serialization
    from cryptography.hazmat.primitives.asymmetric import rsa
    if not re.fullmatch(r'\s*-----BEGIN CERTIFICATE-----\s+[A-Za-z0-9+/=\s]+-----END CERTIFICATE-----\s*', pem):
        raise ValueError('Требуется ровно один публичный X509-сертификат без приватного ключа')
    cert = x509.load_pem_x509_certificate(pem.encode('ascii'))
    key = cert.public_key()
    if not isinstance(key, rsa.RSAPublicKey) or key.key_size < 3072:
        raise ValueError('Для шифрования требуется RSA не менее 3072 бит')
    now = datetime.now(timezone.utc)
    if not cert.not_valid_before_utc <= now < cert.not_valid_after_utc:
        raise ValueError('Сертификат ещё не действует или истёк')
    usage = None
    try:
        usage = cert.extensions.get_extension_for_class(x509.KeyUsage).value
    except x509.ExtensionNotFound:
        pass
    if usage is not None and not usage.key_encipherment:
        raise ValueError('Сертификат не разрешает шифрование ключа')
    return cert.public_bytes(serialization.Encoding.PEM).decode('ascii'), cert.fingerprint(hashes.SHA256()).hex()


def validate_compiled_config(config: dict, profile: dict) -> None:
    """Fail closed when generated artifact names/parameters drift from ingestion contracts."""
    autoexec = config.get('autoexec')
    if not isinstance(autoexec, dict):
        raise ValueError('Конфигурация не содержит autoexec')
    definitions = autoexec.get('artifact_definitions')
    if not isinstance(definitions, list) or len(definitions) != 2:
        raise ValueError('Ожидаются ровно два artifact definition: baseline и Collector')
    baseline = next((item for item in definitions if item.get('name') == 'BroSec.Offline.Baseline'), None)
    collector = next((item for item in definitions if item.get('name') == 'Collector'), None)
    if not baseline or not collector:
        raise ValueError('Отсутствует baseline или Collector artifact')
    sources = baseline.get('sources')
    expected = {SOURCE_LABELS[item] for item in profile['artifacts'] if item in SOURCE_LABELS}
    if not isinstance(sources, list) or {item.get('name') for item in sources} != expected:
        raise ValueError('Список baseline sources не соответствует профилю')
    builtin = {'services': 'Windows.System.Services', 'tasks': 'Windows.System.TaskScheduler', 'startup': 'Windows.Sys.StartupItems'}
    collector_text = json.dumps(collector, ensure_ascii=False)
    for artifact in profile['artifacts']:
        if artifact in builtin and builtin[artifact] not in collector_text:
            raise ValueError(f'В Collector отсутствует встроенный artifact: {builtin[artifact]}')
    if 'password=Password' not in collector_text or 'metadata=Metadata' not in collector_text:
        raise ValueError('Collector не содержит обязательный encrypted metadata contract')


def compile_config(profile: dict, public_certificate: str):
    campaign_id = profile.get('campaign_id', 'manual')
    if not re.fullmatch(r'[A-Za-z0-9_-]{1,120}', campaign_id):
        raise ValueError('Некорректный идентификатор кампании')
    validate_profile(profile['platform'], profile['artifacts'], profile['timeout_seconds'], profile['event_days'])
    reviewed = _reviewed_windows_queries(profile['event_days']) if profile['platform'] == 'windows' else {}
    supported = (BASE_SUPPORTED | PERSISTENCE_QUERIES.keys() | reviewed.keys()
                 if profile['platform'] == 'windows' else BASE_SUPPORTED | LINUX_QUERIES.keys())
    unsupported = sorted(set(profile['artifacts']) - supported)
    if unsupported:
        raise ValueError('Упаковка этих сборов ещё не проверена: ' + ', '.join(unsupported))
    if 'mft_usn' in profile['artifacts'] and set(profile['artifacts']) - {'mft_usn', 'host'}:
        raise ValueError('MFT/USN собирается отдельным профилем вместе с именем хоста. Совместный сбор с остальными источниками зависает')
    if not re.fullmatch('[a-f0-9]{32}', profile['id']):
        raise ValueError('Некорректный идентификатор профиля')
    pem, fingerprint = certificate_info(public_certificate)
    artifact_name = 'BroSec.Offline.Baseline'
    platform = profile['platform']
    definitions = QUERIES | PERSISTENCE_QUERIES | LINUX_QUERIES | reviewed
    artifact = {
        'name': artifact_name, 'type': 'CLIENT',
        'description': 'Read-only bounded baseline. Row limits may truncate evidence.',
        'precondition': "SELECT OS FROM info() WHERE OS = '" + platform + "'",
        'sources': [{'name': definitions[a][0], 'query': definitions[a][1]} for a in profile['artifacts'] if a in definitions],
    }
    builtin_artifacts = {
        'services': 'Windows.System.Services',
        'tasks': 'Windows.System.TaskScheduler',
        'startup': 'Windows.Sys.StartupItems',
    }
    collected_artifacts = json.dumps([artifact_name] + [
        builtin_artifacts[a] for a in profile['artifacts'] if a in builtin_artifacts
    ], ensure_ascii=False)
    collector_query = '''LET Host <= SELECT Hostname FROM info()
LET Parameters <= dict(
  `Windows.System.Services`=dict(Calculate_hashes=FALSE, CertificateInfo=FALSE),
  `Windows.System.TaskScheduler`=dict(AlsoUpload=FALSE, UploadCommands=FALSE),
  `Windows.Sys.StartupItems`=dict(AlsoUpload=FALSE))
LET RandomPassword <= SELECT format(format="%02x", args=rand(range=255)) AS A FROM range(end=50)
LET Password <= join(array=RandomPassword.A)
LET CampaignId <= "__CAMPAIGN_ID__"
LET Metadata <= dict(EncryptedPass=pk_encrypt(data=Password, public_key=PublicCertificate, scheme="X509"), Scheme="X509", PublicKey=PublicCertificate, CampaignId=CampaignId, CollectorSchema="brosec.result.v1")
LET Destination <= format(format="BroSec-%s-%d.zip", args=[Host[0].Hostname, now()])
    SELECT * FROM collect(artifacts=__ARTIFACTS__, args=Parameters, output=Destination,
 password=Password, metadata=Metadata, timeout=Timeout, progress_timeout=120,
 cpu_limit=20, concurrency=1, level=5, format="jsonl")'''.replace('__ARTIFACTS__', collected_artifacts).replace('__CAMPAIGN_ID__', campaign_id)
    # Random-password and X509 metadata format follow Velociraptor's offline Collector.
    # No plaintext password is emitted as a result row or embedded in the config.
    collector = {
        'name': 'Collector',
        'parameters': [
            {'name': 'PublicCertificate', 'default': pem},
            {'name': 'Timeout', 'type': 'int', 'default': str(profile['timeout_seconds'])},
        ],
        'sources': [{'query': collector_query}],
    }
    argv = ['artifacts', 'collect', 'Collector', '--nobanner']
    if platform == 'windows':
        argv.append('--require_admin')
    config = {'autoexec': {'argv': argv, 'artifact_definitions': [artifact, collector]}}
    validate_compiled_config(config, profile)
    encoded = json.dumps(config, ensure_ascii=False, indent=2).encode('utf-8')
    if b'PRIVATE KEY' in encoded or b'hard_memory_limit' in encoded:
        raise ValueError('Запрещённые данные в конфигурации')
    manifest = {
        'schema': 'brosec.collector-config.v1', 'profile_id': profile['id'],
        'campaign_id': campaign_id, 'transport': 'offline_result_upload',
        'platform': platform, 'artifacts': list(profile['artifacts']),
        'certificate_sha256': fingerprint, 'config_sha256': hashlib.sha256(encoded).hexdigest(),
        'encryption': 'X509', 'config_only': True,
        'limitations': ['Моментальный снимок, не история активности',
                        'Лимиты строк: процессы 10000, соединения 20000',
                        'Синтаксис и выполнение требуют проверки целевой версией Velociraptor'],
    }
    return encoded, manifest
