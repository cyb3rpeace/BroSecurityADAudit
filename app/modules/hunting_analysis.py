"""Deterministic baseline review, not malware attribution or an incident verdict."""
import ipaddress
import re
from datetime import datetime, timezone
from urllib.parse import unquote

VERSION = 'forensic-triage-6'
MAX_FINDINGS = 200
SAMPLE_PER_RULE = 20
BASELINE_KINDS = frozenset({
    'Host', 'Processes', 'Network', 'Services', 'Tasks', 'Startup',
    'Accounts', 'SecurityEvents', 'PowerShellEvents', 'DefenderEvents', 'RDPEvents',
    'WMIPersistence', 'RegistryRunKeys', 'Prefetch', 'Amcache', 'LnkJumpLists',
    'SRUM', 'MftUsn', 'LinuxServices', 'LinuxCron', 'LinuxSuidSgid',
})
SECURITY_REVIEW_IDS = frozenset({4625, 4698, 4699, 4700, 4701, 4702, 4720, 4728, 4732})
DEFENDER_REVIEW_IDS = frozenset({1116, 1117, 5001})
RDP_LABELS = {
    21: 'EventID 21 · вход в сеанс RDP',
    22: 'EventID 22 · запуск оболочки RDP',
    23: 'EventID 23 · выход из сеанса RDP',
    24: 'EventID 24 · отключение сеанса RDP',
    25: 'EventID 25 · повторное подключение RDP',
}
EXEC_PATTERN = re.compile(
    r"frombase64string|downloadstring|downloadfile|invoke-expression|invoke-webrequest|"
    r"net\.webclient|start-bitstransfer|-encodedcommand|(?<![a-z0-9])-enc\s|"
    r"(?<![a-z])iex(?:\s|\()|(?<![a-z])iwr(?:\s|\()",
    re.IGNORECASE,
)
TRANSIENT_PATH = re.compile(r'(?:^|/)(temp|downloads|desktop|public)(?=/|$)', re.IGNORECASE)
EXECUTABLE_FILE = re.compile(r'\.(?:exe|dll|scr|ps1|bat|cmd|vbs|js|hta|msi)$', re.IGNORECASE)
OFFICE_PARENTS = frozenset({'winword.exe', 'excel.exe', 'outlook.exe', 'powerpnt.exe', 'chrome.exe', 'msedge.exe', 'firefox.exe', 'iexplore.exe'})
SCRIPT_CHILDREN = frozenset({'powershell.exe', 'pwsh.exe', 'cmd.exe', 'mshta.exe', 'wscript.exe', 'cscript.exe', 'certutil.exe', 'bitsadmin.exe'})
SUID_PREFIXES = ('/bin/', '/sbin/', '/usr/bin/', '/usr/sbin/', '/usr/lib/', '/usr/libexec/', '/usr/local/bin/', '/usr/local/sbin/')
NOTABLE_LABELS = {
    ('SecurityEvents', 4625): 'EventID 4625 · неудачный вход',
    ('SecurityEvents', 4698): 'EventID 4698 · создание запланированной задачи',
    ('SecurityEvents', 4699): 'EventID 4699 · удаление запланированной задачи',
    ('SecurityEvents', 4700): 'EventID 4700 · включение запланированной задачи',
    ('SecurityEvents', 4701): 'EventID 4701 · отключение запланированной задачи',
    ('SecurityEvents', 4702): 'EventID 4702 · изменение запланированной задачи',
    ('SecurityEvents', 4720): 'EventID 4720 · создание учётной записи',
    ('SecurityEvents', 4728): 'EventID 4728 · добавление в глобальную группу',
    ('SecurityEvents', 4732): 'EventID 4732 · добавление в локальную группу',
    ('SecurityEvents', 'process_marker'): 'Запуск с загрузкой или кодированной командой',
    ('SecurityEvents', 'process_spawn'): 'Браузер или офис запустил командный интерпретатор',
    ('SecurityEvents', 'process_transient'): 'Процесс запущен из временного каталога, загрузок, Public или рабочего стола',
    ('PowerShellEvents', 4103): 'EventID 4103 · загрузка или кодированная команда',
    ('PowerShellEvents', 4104): 'EventID 4104 · загрузка или кодированная команда',
    ('DefenderEvents', 1116): 'EventID 1116 · обнаружение',
    ('DefenderEvents', 1117): 'EventID 1117 · действие по обнаружению',
    ('DefenderEvents', 5001): 'EventID 5001 · отключение защиты в реальном времени',
    ('LinuxSuidSgid', 'unusual'): 'SUID или SGID вне стандартных каталогов',
    ('Prefetch', 'transient'): 'Prefetch из временного каталога, загрузок, Public или рабочего стола',
    ('Amcache', 'transient'): 'Amcache из временного каталога, загрузок, Public или рабочего стола',
    ('LnkJumpLists', 'transient'): 'Ярлык или Jump List указывает на временный каталог, загрузки, Public или рабочий стол',
    ('MftUsn', 'transient'): 'Исполняемый файл MFT или USN из временного каталога, загрузок, Public или рабочего стола',
}
SECURITY_REASONS = {
    4625: 'EventID 4625: неудачный вход. Имя учётной записи и адрес в вывод не копируются.',
    4698: 'EventID 4698: создана запланированная задача. Текст задачи в вывод не копируется.',
    4699: 'EventID 4699: удалена запланированная задача. Текст задачи в вывод не копируется.',
    4700: 'EventID 4700: запланированная задача включена. Текст задачи в вывод не копируется.',
    4701: 'EventID 4701: запланированная задача отключена. Текст задачи в вывод не копируется.',
    4702: 'EventID 4702: запланированная задача изменена. Текст задачи в вывод не копируется.',
    4720: 'EventID 4720: создана учётная запись. Имя в вывод не копируется.',
    4728: 'EventID 4728: изменено членство в глобальной группе. Имена в вывод не копируются.',
    4732: 'EventID 4732: изменено членство в локальной группе. Имена в вывод не копируются.',
}

FILE_ROLE = {'MftUsn': 'appeared', 'Prefetch': 'executed', 'Amcache': 'executed', 'LnkJumpLists': 'opened', 'SecurityEvents': 'launched', 'Processes': 'launched'}
MAX_FILE_SIGHTINGS = 4000
MAX_FILE_TRACES = 1000

TRIAGE = {
    'priority': {'level': 'high', 'confidence': 0.84, 'score': 90},
    'review': {'level': 'high', 'confidence': 0.72, 'score': 70},
    'observation': {'level': 'medium', 'confidence': 0.58, 'score': 40},
}


class BaselineReview:
    def __init__(self):
        self.findings = []
        self.matches = 0
        self.counts = {kind: 0 for kind in BASELINE_KINDS}
        self.sources = set()
        self.unsupported = set()
        self.processes = {}
        self.persistence = []
        self.network = []
        self.correlated = False
        self.process_network = []
        self.timeline = []
        self.notable = {}
        self.samples = {}
        self.file_sightings = []
        self.file_sightings_truncated = False

    @staticmethod
    def _parse_time(value):
        if not isinstance(value, str) or not value.strip():
            return None
        try:
            parsed = datetime.fromisoformat(value.strip().replace('Z', '+00:00'))
        except ValueError:
            return None
        if parsed.tzinfo is None:
            parsed = parsed.replace(tzinfo=timezone.utc)
        return parsed.astimezone(timezone.utc).isoformat()

    def _timestamp(self, row):
        for key in ('Timestamp', 'Time', 'EventTime', 'CreateTime', 'LastWriteTime', 'TimeCreated', 'TimeStamp', 'EndTime'):
            parsed = self._parse_time(row.get(key))
            if parsed:
                return parsed
        return None

    def _clock(self, row):
        parsed = self._timestamp(row)
        if parsed:
            return parsed
        for key in ('CreationTime', 'ModificationTime', 'InstallDate'):
            parsed = self._parse_time(row.get(key))
            if parsed:
                return parsed
        runs = row.get('LastRunTimes')
        if isinstance(runs, list):
            for item in runs:
                parsed = self._parse_time(item)
                if parsed:
                    return parsed
        return None

    @staticmethod
    def source_kind(source):
        decoded = unquote(source)
        match = re.fullmatch(r'results/BroSec\.Offline\.Baseline/([A-Za-z0-9]+)\.json', decoded)
        if match and match[1] in BASELINE_KINDS:
            return match[1]
        builtin_paths = {
            'results/Windows.System.Services.json': 'Services',
            'results/Windows.System.Services/Analysis.json': 'Services',
            'results/Windows.System.TaskScheduler.json': 'Tasks',
            'results/Windows.System.TaskScheduler/Analysis.json': 'Tasks',
            'results/Windows.Sys.StartupItems.json': 'Startup',
            'results/Windows.Sys.StartupItems/Analysis.json': 'Startup',
        }
        return builtin_paths.get(decoded)

    @staticmethod
    def _event_id(row):
        value = row.get('EventID')
        if isinstance(value, dict):
            value = value.get('Value')
        try:
            return int(value)
        except (TypeError, ValueError):
            return None

    @staticmethod
    def _joined_text(row, keys):
        parts = []
        for key in keys:
            value = row.get(key)
            if isinstance(value, str):
                parts.append(value)
            elif isinstance(value, dict):
                parts.extend(str(item) for item in value.values() if isinstance(item, str))
        return ' '.join(parts)

    @classmethod
    def _powershell_marker(cls, row):
        return EXEC_PATTERN.search(cls._joined_text(row, ('Message', 'EventData', 'ScriptBlockText', 'CommandLine'))) is not None

    @staticmethod
    def _base_name(value):
        if not isinstance(value, str):
            return ''
        return value.replace('\\', '/').rsplit('/', 1)[-1].casefold()

    @classmethod
    def _transient(cls, value):
        if not isinstance(value, str) or ('/' not in value and '\\' not in value):
            return False
        return TRANSIENT_PATH.search(value.replace('\\', '/')) is not None

    @staticmethod
    def _executable(value):
        if not isinstance(value, str):
            return False
        name = value.replace('\\', '/').rsplit('/', 1)[-1]
        return EXECUTABLE_FILE.search(name) is not None

    @staticmethod
    def _safe_name(value):
        if not isinstance(value, str):
            return None
        name = value.replace('\\', '/').rsplit('/', 1)[-1].strip()
        if not name or len(name) > 180 or any(char in name for char in '/\\\n\r\t'):
            return None
        return name

    @classmethod
    def _place(cls, value):
        if not isinstance(value, str):
            return None
        matches = list(TRANSIENT_PATH.finditer(value.replace('\\', '/')))
        return matches[-1].group(1).lower() if matches else None

    @staticmethod
    def _safe_hash(row):
        for key in ('SHA256', 'SHA1', 'Sha256', 'Sha1'):
            value = row.get(key)
            if isinstance(value, str) and re.fullmatch(r'[A-Fa-f0-9]{32,64}', value.strip()):
                return value.strip().lower()
        return None

    def _indicator(self, row, name_keys, parent_keys=()):
        data = row.get('EventData') if isinstance(row.get('EventData'), dict) else {}
        def lookup(key):
            return row.get(key) if key in row else data.get(key)
        name = where = parent = None
        for key in name_keys:
            value = lookup(key)
            name = name or self._safe_name(value)
            where = where or self._place(value)
        for key in parent_keys:
            parent = self._safe_name(lookup(key))
            if parent:
                break
        digest = self._safe_hash(row)
        when = self._clock(row)
        if not any((name, parent, digest, when, where)):
            return None
        indicator = {}
        if name:
            indicator['name'] = name
        if parent:
            indicator['parent'] = parent
        if digest:
            indicator['hash'] = digest
        if when:
            indicator['when'] = when
        if where:
            indicator['where'] = where
        return indicator

    def _remember_file(self, source, index, artifact):
        if not artifact or not artifact.get('name'):
            return
        if len(self.file_sightings) >= MAX_FILE_SIGHTINGS:
            self.file_sightings_truncated = True
            return
        kind = self.source_kind(source) or ''
        self.file_sightings.append({'name': artifact['name'], 'hash': artifact.get('hash'), 'parent': artifact.get('parent'), 'when': artifact.get('when'), 'where': artifact.get('where'), 'source': source, 'row_number': index + 1, 'row_offset': index, 'role': FILE_ROLE.get(kind, 'seen'), 'kind': kind})

    def _file_traces(self):
        by_hash = {}
        by_name = {}
        order = []
        def bucket(sight):
            name_key = sight['name'].casefold()
            digest = sight.get('hash')
            if digest and digest in by_hash:
                return by_hash[digest]
            if digest:
                existing = by_name.get(name_key, [])
                if len(existing) == 1 and not existing[0].get('hash'):
                    group = existing[0]
                    group['hash'] = digest
                    by_hash[digest] = group
                    return group
                group = {'name': sight['name'], 'hash': digest, 'sightings': []}
                by_hash[digest] = group
                by_name.setdefault(name_key, []).append(group)
                order.append(group)
                return group
            named = by_name.get(name_key, [])
            plain = [group for group in named if not group.get('hash')]
            if len(named) == 1:
                return named[0]
            if plain:
                return plain[0]
            group = {'name': sight['name'], 'hash': None, 'sightings': []}
            by_name.setdefault(name_key, []).append(group)
            order.append(group)
            return group
        for sight in self.file_sightings:
            group = bucket(sight)
            if len(group['sightings']) < 8:
                group['sightings'].append(sight)
            else:
                group['more'] = True
        traces = []
        for group in order:
            roles, kinds, parents, wheres, times = [], [], [], [], []
            for sight in group['sightings']:
                if sight['role'] not in roles:
                    roles.append(sight['role'])
                if sight['kind'] not in kinds:
                    kinds.append(sight['kind'])
                if sight.get('parent') and sight['parent'] not in parents:
                    parents.append(sight['parent'])
                if sight.get('where') and sight['where'] not in wheres:
                    wheres.append(sight['where'])
                if sight.get('when'):
                    times.append(sight['when'])
            traces.append({'name': group['name'], 'hash': group.get('hash'), 'parents': parents[:4], 'where': wheres[0] if wheres else None, 'roles': roles, 'kinds': kinds, 'first_seen': min(times) if times else None, 'last_seen': max(times) if times else None, 'sightings': [{key: sight[key] for key in ('source', 'row_number', 'row_offset', 'role', 'when', 'parent', 'kind') if sight.get(key) is not None} for sight in group['sightings']]})
        traces.sort(key=lambda item: (-len(item['roles']), -len(item['kinds']), item['name'].casefold()))
        return traces[:MAX_FILE_TRACES]

    def _note(self, kind, event_id):
        key = (kind, event_id)
        self.notable[key] = self.notable.get(key, 0) + 1

    def add(self, rule, title, reason, source, index, severity='review', checks=None, sample_key=None, artifact=None):
        self.matches += 1
        triage = TRIAGE.get(severity, TRIAGE['review'])
        bucket = self.samples.setdefault(sample_key or rule, [])
        if len(bucket) < SAMPLE_PER_RULE:
            item = {'rule_id': rule, 'title': title, 'reason': reason,
                                  'source': source, 'row_offset': index, 'row_number': index + 1,
                                  'classification': severity, 'triage_level': triage['level'],
                                  'confidence': triage['confidence'], 'risk_score': triage['score'],
                                  'status': 'needs_review', 'recommended_checks': checks or [
                                      'Сохранить исходную строку и проверить временную шкалу',
                                      'Проверить владельца, подпись и хеш связанного файла',
                                      'Сопоставить с изменениями, журналами и активностью пользователя',
                                  ]}
            if artifact:
                item['artifact'] = artifact
            bucket.append(item)

    def _select_findings(self):
        keys = list(self.samples)
        cursors = dict.fromkeys(keys, 0)
        selected = []
        while len(selected) < MAX_FINDINGS:
            progressed = False
            for key in keys:
                items = self.samples[key]
                cursor = cursors[key]
                if cursor >= len(items):
                    continue
                selected.append(items[cursor])
                cursors[key] = cursor + 1
                progressed = True
                if len(selected) >= MAX_FINDINGS:
                    break
            if not progressed:
                break
        return selected

    def _iter_samples(self):
        for items in self.samples.values():
            yield from items

    @staticmethod
    def _notable_label(kind, code):
        label = NOTABLE_LABELS.get((kind, code))
        if label:
            return label
        if kind == 'RDPEvents' and isinstance(code, int):
            return RDP_LABELS.get(code, f'EventID {code} · сеанс RDP')
        return None

    def consume(self, source, index, row):
        self.sources.add(source)
        timestamp = self._timestamp(row)
        if timestamp:
            self.timeline.append({'timestamp': timestamp, 'source': source, 'row_number': index + 1})
        # Do not infer telemetry type merely from arbitrary JSON field names.
        kind = self.source_kind(source)
        if kind is None:
            self.unsupported.add(source)
            return
        self.counts[kind] += 1
        if kind == 'Processes':
            pid = row.get('Pid')
            if isinstance(pid, int):
                self.processes[pid] = row
            exe = row.get('Exe')
            if not isinstance(exe, str):
                return
            lower = exe.lower().replace('\\', '/')
            if re.match(r'^[a-z]:/(?:users/[^/]+/(?:appdata/(?:local/temp|roaming)|downloads)|windows/temp|temp)/', lower) or lower.startswith(('/tmp/', '/var/tmp/', '/dev/shm/')):
                indicator = self._indicator(row, ('Exe',))
                self._remember_file(source, index, indicator)
                self.add('process.transient_path', 'Процесс запущен из временного или пользовательского каталога',
                         'Путь может использоваться для временных инструментов, установщиков или закрепления. Проверьте назначение, владельца, подпись и хеш файла. Права записи не проверены.', source, index, artifact=indicator)
            if lower.startswith(('/home/', '/root/')) and lower.endswith(' (deleted)'):
                self.add('process.deleted_user_binary', 'Удалённый исполняемый файл процесса в домашнем каталоге',
                         'Суффикс (deleted) требует проверки: это может быть обновление или удаление работающего файла. Сам по себе не доказывает сокрытие.', source, index)
        elif kind == 'Services':
            self.persistence.append((kind, row, source, index))
            path = row.get('PathName') or row.get('AbsoluteExePath') or row.get('ServiceDll')
            if isinstance(path, str) and re.search(r'(?i)(?:^|[\\/])(?:temp|downloads|appdata|users\\[^\\/]+\\desktop)(?:[\\/]|$)', path):
                self.add('persistence.service_transient_path', 'Служба запускается из пользовательского или временного каталога',
                         'Путь службы требует проверки владельца, подписи и необходимости запуска. Это эвристика, а не подтверждение вредоносности.', source, index)
        elif kind == 'Tasks':
            self.persistence.append((kind, row, source, index))
            command = row.get('Command')
            if isinstance(command, str) and re.search(r'(?i)(?:temp|downloads|appdata|users\\[^\\/]+\\desktop)', command):
                self.add('persistence.task_transient_path', 'Задание планировщика запускает файл из пользовательского или временного каталога',
                         'Команда задания требует проверки владельца, подписи и триггера запуска. Это эвристика, а не подтверждение вредоносности.', source, index)
        elif kind == 'Startup':
            self.persistence.append((kind, row, source, index))
            details = row.get('Details')
            if isinstance(details, str) and re.search(r'(?i)(?:temp|downloads|appdata|users\\[^\\/]+\\desktop)', details):
                self.add('persistence.startup_transient_path', 'Элемент автозапуска указывает на пользовательский или временный каталог',
                         'Путь автозапуска требует проверки владельца и подписи. Это эвристика, а не подтверждение вредоносности.', source, index)
        elif kind == 'SecurityEvents':
            event_id = self._event_id(row)
            data = row.get('EventData') if isinstance(row.get('EventData'), dict) else {}
            if event_id == 4688:
                command = data.get('CommandLine')
                indicator = self._indicator(row, ('NewProcessName',), ('ParentProcessName',))
                remembered = False
                if isinstance(command, str) and EXEC_PATTERN.search(command):
                    self._note(kind, 'process_marker')
                    self.add('security.process_marker', 'Процесс запущен с загрузкой или кодированной командой',
                             'В командной строке запуска найден маркер загрузки, раскодирования или веб-запроса. Сама команда в вывод не копируется.', source, index, 'priority', sample_key='security.process_marker', artifact=indicator)
                    remembered = True
                if self._base_name(data.get('ParentProcessName')) in OFFICE_PARENTS and self._base_name(data.get('NewProcessName')) in SCRIPT_CHILDREN:
                    self._note(kind, 'process_spawn')
                    self.add('security.process_spawn', 'Браузер или офис запустил командный интерпретатор',
                             'Родитель относится к браузеру или офисному приложению, дочерний процесс — интерпретатор или утилита загрузки. Командная строка в вывод не копируется.', source, index, 'priority', sample_key='security.process_spawn', artifact=indicator)
                    remembered = True
                if self._transient(data.get('NewProcessName')):
                    self._note(kind, 'process_transient')
                    self.add('security.process_transient', 'Процесс запущен из каталога для временных или пользовательских файлов',
                             'Исполняемый файл лежит во временном каталоге, загрузках, Public или на рабочем столе. Путь в вывод не копируется.', source, index, 'observation', sample_key='security.process_transient', artifact=indicator)
                    remembered = True
                if remembered:
                    self._remember_file(source, index, indicator)
            if event_id in SECURITY_REVIEW_IDS:
                self._note(kind, event_id)
                self.add('security.notable_event', 'Событие Security требует проверки',
                         SECURITY_REASONS.get(event_id, 'Событие Security требует проверки. Текст события в вывод не копируется.'), source, index, sample_key=f'security.{event_id}')
        elif kind == 'PowerShellEvents':
            event_id = self._event_id(row)
            if event_id in {4103, 4104} and self._powershell_marker(row):
                self._note(kind, event_id)
                self.add('powershell.encoded_or_download', 'PowerShell содержит загрузку или кодированную команду',
                         'В событии 4103 или 4104 найден маркер загрузки, раскодирования или Invoke-Expression. Текст скрипта в вывод не копируется.', source, index)
        elif kind == 'DefenderEvents':
            event_id = self._event_id(row)
            if event_id in DEFENDER_REVIEW_IDS:
                self._note(kind, event_id)
                self.add('defender.detection_or_disabled', 'Defender сообщил об обнаружении или отключении защиты',
                         f'EventID {event_id}. Проверьте, это штатное действие администратора или необъяснённое изменение. Содержимое угрозы в вывод не копируется.', source, index)
        elif kind == 'WMIPersistence':
            self.add('persistence.wmi_subscription', 'Найдена постоянная WMI-подписка',
                     'Постоянная подписка может переживать перезагрузку. Проверьте фильтр и потребителя. Команда из подписки в вывод не копируется.', source, index)
        elif kind == 'RegistryRunKeys':
            data = row.get('Data') or row.get('Value')
            if isinstance(data, str) and re.search(r'(?i)(?:temp|downloads|appdata|users\\[^\\/]+\\desktop)', data):
                self.add('persistence.run_key_transient_path', 'Run/RunOnce указывает на пользовательский или временный каталог',
                         'Значение автозапуска требует проверки владельца и подписи. Это эвристика, а не подтверждение вредоносности.', source, index)
        elif kind == 'RDPEvents':
            event_id = self._event_id(row)
            if event_id is not None:
                self._note(kind, event_id)
        elif kind == 'MftUsn':
            paths = [row.get(key) for key in ('OSPath', 'FileName', 'Filename')]
            if any(self._transient(value) and self._executable(value) for value in paths):
                indicator = self._indicator(row, ('OSPath', 'FileName', 'Filename'))
                self._remember_file(source, index, indicator)
                self._note(kind, 'transient')
                self.add('artifact.transient_path', 'Исполняемый файл лежит во временном или пользовательском каталоге',
                         'Запись MFT или USN относится к исполняемому файлу во временном каталоге, загрузках, Public или на рабочем столе. Путь в вывод не копируется.', source, index, 'observation', sample_key='MftUsn.transient', artifact=indicator)
        elif kind in {'Prefetch', 'Amcache', 'LnkJumpLists'}:
            if any(self._transient(row.get(key)) for key in ('FullPath', 'Binary', 'Executable', 'ImagePath', 'LinkTarget', 'LocalBasePath', 'Target', 'OSPath', 'FileName')):
                indicator = self._indicator(row, ('FullPath', 'Executable', 'Binary', 'ExecutablePath', 'PrefetchFileName', 'Name', 'LinkTarget', 'OSPath', 'FileName'))
                self._remember_file(source, index, indicator)
                self._note(kind, 'transient')
                self.add('artifact.transient_path', 'След исполнения указывает на временный или пользовательский каталог',
                         'Запись Prefetch, Amcache или ярлыка относится к временному каталогу, загрузкам, Public или рабочему столу. Путь в вывод не копируется.', source, index, 'observation', sample_key=f'{kind}.transient', artifact=indicator)
        elif kind == 'LinuxSuidSgid':
            path = row.get('OSPath')
            if isinstance(path, str) and path.startswith('/') and not path.startswith(SUID_PREFIXES):
                self._note(kind, 'unusual')
                self.add('linux.suid_unusual', 'SUID или SGID вне стандартных каталогов',
                         'Файл с повышенным режимом лежит вне каталогов поставки. Путь в вывод не копируется.', source, index, 'observation', sample_key='linux.suid_unusual')
        elif kind == 'LinuxCron':
            content = row.get('Content') or row.get('Command') or ''
            if isinstance(content, str) and re.search(r'(?i)(curl|wget).{0,80}(sh|bash)|powershell', content):
                self.add('linux.cron_download', 'Задание cron загружает и запускает код',
                         'В тексте cron есть загрузка с последующим запуском интерпретатора. Сама строка в вывод не копируется.', source, index)
        elif kind == 'Network':
            self.network.append((row, source, index))
            status = str(row.get('Status', '')).upper()
            local = row.get('LocalIP')
            port = row.get('LocalPort')
            if status == 'LISTEN' and local in ('0.0.0.0', '::') and type(port) is int and port in {22, 3389, 445, 5985, 5986}:
                self.add('network.management_listener', 'Служба удалённого доступа слушает wildcard-интерфейс',
                         f'Локальный порт {port}: проверьте необходимость службы и ограничения firewall. LISTEN не означает доступность из другой сети.', source, index, 'observation')
            remote = row.get('RemoteIP')
            if status not in {'ESTAB', 'ESTABLISHED'} or not isinstance(remote, str):
                return
            try:
                address = ipaddress.ip_address(remote)
            except ValueError:
                return
            if address.is_global:
                self.add('network.public_peer', 'Установлено соединение с публичным IP-адресом',
                         'Публичный адрес не является индикатором C2 сам по себе. Проверьте назначение соединения и процесс; DNS, репутация и содержимое трафика не проверялись.', source, index, 'observation')

    def result(self, source_summaries):
        expected = set()
        correlation_count = 0
        suspicious_paths = []
        for finding in self._iter_samples():
            if finding['rule_id'].startswith(('process.', 'persistence.')):
                suspicious_paths.append(finding['row_offset'])
        process_pids = set(self.processes)
        for row, source, index in self.network:
            pid = row.get('Pid')
            if isinstance(pid, int) and pid in process_pids and isinstance(row.get('RemoteIP'), str):
                if any(x['rule_id'] == 'correlation.process_network' and x['row_offset'] == index for x in self._iter_samples()):
                    continue
                if row.get('Status', '').upper() in ('ESTAB', 'ESTABLISHED'):
                    correlation_count += 1
                    process = self.processes[pid]
                    self.process_network.append({'pid': pid, 'process_source': next((x[1] for x in self.network if x[0] is row), source), 'network_source': source, 'network_row_number': index + 1, 'exe': process.get('Exe'), 'remote_ip': row.get('RemoteIP')})
                    self.add('correlation.process_network', 'Процесс и сетевое соединение требуют совместной проверки',
                                 'Строка Network ссылается на PID из Processes. Проверьте исполняемый путь, пользователя, назначение удалённого узла и время.', source, index, 'review', [
                                     'Сопоставить PID с Processes и сохранить Exe/Username',
                                     'Проверить DNS, репутацию и назначение RemoteIP',
                                     'Сверить с persistence и Security/PowerShell событиями',
                                 ])
        persistence_count = 0
        process_paths = {str(row.get('Exe', '')).casefold().replace('\\', '/') : (pid, row) for pid, row in self.processes.items() if isinstance(row.get('Exe'), str)}
        for kind, row, source, index in self.persistence:
            candidate = row.get('PathName') or row.get('AbsoluteExePath') or row.get('Command') or row.get('Details')
            if not isinstance(candidate, str):
                continue
            candidate_norm = candidate.casefold().replace('\\', '/')
            matches = [(pid, process) for path, (pid, process) in process_paths.items() if path and path in candidate_norm]
            if matches:
                persistence_count += 1
                self.add('correlation.process_persistence', 'Процесс связан с persistence-источником', f'Persistence {kind} содержит путь/команду, связанную с исполняемым процессом. Проверьте пользователя, время создания и подпись.', source, index, 'review', ['Сопоставить PID/PPID и пользователя процесса', 'Проверить подпись, hash и ACL файла', 'Сверить время persistence с запуском процесса'])
        self.correlated = correlation_count > 0 or persistence_count > 0
        self.findings = self._select_findings()

        unsupported = set(self.unsupported)
        for item in source_summaries:
            kind = self.source_kind(item['source'])
            if kind:
                expected.add(kind)
            else:
                unsupported.add(item['source'])
        level_counts = {}
        for finding in self.findings:
            level = finding['triage_level']
            level_counts[level] = level_counts.get(level, 0) + 1
        notable_counts = [{'source': kind, 'event_id': code, 'count': count, 'label': label} for (kind, code), count in sorted(self.notable.items(), key=lambda item: (item[0][0], str(item[0][1]))) if count and (label := self._notable_label(kind, code))]
        return {'ruleset': VERSION, 'verdict': 'not_determined', 'findings': self.findings, 'notable_counts': notable_counts, 'file_traces': self._file_traces(), 'file_traces_truncated': self.file_sightings_truncated,
                'matched_rules': self.matches, 'returned_findings': len(self.findings),
                'triage_summary': {'by_level': level_counts, 'manual_review_required': self.matches > 0,
                                   'max_risk_score': max((x['risk_score'] for x in self.findings), default=0),
                                   'correlations': {'process_network': correlation_count, 'process_persistence': persistence_count, 'active': self.correlated},
                                   'timeline': sorted(self.timeline, key=lambda x: x['timestamp'])[:500],
                                   'process_network_evidence': self.process_network[:200]},

                'truncated': self.matches > MAX_FINDINGS, 'rows_reviewed': self.counts,
                'source_coverage': [{'source': item['source'], 'rows': item['rows'] if isinstance(item.get('rows'), int) else self.counts.get(self.source_kind(item['source']) or '', 0), 'supported': self.source_kind(item['source']) is not None} for item in source_summaries],
                'missing_sources': sorted({'Host', 'Processes', 'Network'} - expected),
                'empty_sources': [k for k in sorted(expected & self.counts.keys()) if self.counts[k] == 0],
                'unsupported_sources': sorted(unsupported),
                'limitations': ['Отсутствие срабатываний не подтверждает отсутствие угроз',
                                'Подсчитываются все источники сборщика. Отдельная проверка создаётся для выбранных EventID Security и Defender, запуска с загрузкой или из браузера, PowerShell, WMI, исполняемых следов во временных каталогах и необычных SUID. Обычные запуски процессов и неисполняемые записи MFT не поднимаются в находки',
                                'Нет проверки подписей, хешей по репутации, ACL, истории событий и полноты сбора',
                                'Одинаковое имя или хеш из MFT, Prefetch, Amcache, ярлыка и запуска собирается в одну карточку файла. Без хеша это совпадение имени, а не доказательство, что файл один и тот же',
                                'Классификация «наблюдение» не является уязвимостью или подтверждённой атакой',
                                'Источник и строки получены из загруженного архива, авторство не подтверждено']}
