"""Bounded, non-extracting reader for X509 Velociraptor containers.

Uploaded filenames and certificate metadata never select a tenant or key path.
No uploaded scripts or artifacts are executed.
"""
import base64
import io
import json
import stat
import zipfile
from pathlib import PurePosixPath, Path

MAX_UPLOAD = 128 * 1024 * 1024
MAX_EXPANDED = 512 * 1024 * 1024
MAX_FILES = 2000
MAX_ROWS = 100000
MAX_LINE = 1024 * 1024


def checked_members(archive):
    members = archive.infolist()
    if len(members) > MAX_FILES or sum(x.file_size for x in members) > MAX_EXPANDED:
        raise ValueError('Превышен лимит файлов или распакованного размера')
    seen = set()
    for member in members:
        name = member.filename
        path = PurePosixPath(name)
        if name in seen or '\\' in name or ':' in name or path.is_absolute() or '..' in path.parts or '\x00' in name:
            raise ValueError('Небезопасный или повторяющийся путь в архиве')
        if stat.S_ISLNK(member.external_attr >> 16):
            raise ValueError('Ссылки в архиве запрещены')
        seen.add(name)
    return {m.filename: m for m in members}


def summarize_container(data: bytes | Path, key_root: Path, company_id: int, row_callback=None):
    from cryptography.hazmat.primitives import hashes, serialization
    from cryptography.hazmat.primitives.asymmetric import padding
    import pyzipper
    if type(company_id) is not int or company_id <= 0:
        raise ValueError('Некорректная компания')
    if isinstance(data, (str, Path)):
        data = Path(data)
        if data.is_symlink() or not data.is_file():
            raise ValueError('Файл архива недоступен')
        if data.stat().st_size > MAX_UPLOAD:
            raise ValueError('Архив превышает 128 МиБ')
        source = data
    else:
        if len(data) > MAX_UPLOAD:
            raise ValueError('Архив превышает 128 МиБ')
        source = io.BytesIO(data)
    key_path = key_root / str(company_id) / 'offline-keypair.pem'
    if not key_path.is_file() or key_path.is_symlink():
        raise ValueError('Ключ компании не найден; сначала создайте сборщик')
    try:
        with pyzipper.AESZipFile(source) as outer:
            members = checked_members(outer)
            if 'metadata.json' not in members or 'data.zip' not in members:
                raise ValueError('Ожидается зашифрованный контейнер Velociraptor')
            if not members['data.zip'].flag_bits & 1:
                raise ValueError('data.zip должен быть зашифрован')
            if members['metadata.json'].file_size > 65536:
                raise ValueError('Слишком большой metadata.json')
            metadata = json.loads(outer.read('metadata.json'))
            if isinstance(metadata, list) and len(metadata) == 1:
                metadata = metadata[0]
            if not isinstance(metadata, dict):
                raise ValueError('Некорректные метаданные контейнера')
            if str(metadata.get('Scheme', '')).lower() != 'x509':
                raise ValueError('Поддерживается только X509-контейнер')
            campaign_id = metadata.get('CampaignId', 'manual')
            if not isinstance(campaign_id, str) or len(campaign_id) > 120:
                raise ValueError('Некорректная кампания в метаданных контейнера')
            encrypted = base64.b64decode(metadata['EncryptedPass'], validate=True)
            key_data = key_path.read_bytes().split(b'-----BEGIN CERTIFICATE-----')[0]
            key = serialization.load_pem_private_key(key_data, password=None)
            password = key.decrypt(encrypted, padding.OAEP(mgf=padding.MGF1(hashes.SHA512()), algorithm=hashes.SHA512(), label=None))
            outer.setpassword(password)
            inner_data = outer.read('data.zip')
        results = []; total = 0; hostnames = set()
        with pyzipper.AESZipFile(io.BytesIO(inner_data)) as inner:
            members = checked_members(inner)
            inner.setpassword(password)
            # Read all members to validate CRC/authentication, but never extract to disk.
            for name, member in members.items():
                if member.is_dir():
                    continue
                is_result = name.startswith('results/') and name.endswith('.json')
                count = 0
                with inner.open(name) as stream:
                    if is_result:
                        for line in iter(lambda: stream.readline(MAX_LINE + 1), b''):
                            if len(line) > MAX_LINE:
                                raise ValueError('Слишком длинная строка результата')
                            if line.strip():
                                row = json.loads(line)
                                if not isinstance(row, dict):
                                    raise ValueError('Ожидаются JSON-объекты результатов')
                                if row_callback is not None:
                                    row_callback(name, count, row)
                                for key in ('Hostname', 'Host', 'Fqdn'):
                                    value = row.get(key)
                                    if isinstance(value, str) and value.strip() and len(value) <= 253:
                                        hostnames.add(value.strip())
                                total += 1; count += 1
                                if total > MAX_ROWS:
                                    raise ValueError('Превышен лимит строк результатов')
                    else:
                        while stream.read(1024 * 1024):
                            pass
                if is_result:
                    results.append({'source': name, 'rows': count})
        if not results:
            raise ValueError('В контейнере нет JSONL-результатов')
        return {'status': 'parsed', 'sources': results, 'total_rows': total,
                'campaign_id': campaign_id,
                'collector_schema': metadata.get('CollectorSchema', 'legacy'),
                'hostnames': sorted(hostnames),
                'limitations': ['Успешная расшифровка не подтверждает авторство или подлинность данных',
                                'Полнота сбора и журналы ошибок ещё не оценены',
                                'Это сводка импорта, не заключение об отсутствии угроз']}
    except (ValueError, KeyError, TypeError, OSError, RuntimeError, zipfile.BadZipFile, pyzipper.BadZipFile, NotImplementedError) as exc:
        raise ValueError('Контейнер не принят: неверный формат, ключ компании или повреждённые данные') from exc
