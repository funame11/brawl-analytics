"""Encrypted, day-partitioned input cache; all statistics still run in Python."""
import gzip
import json
import logging
import os
import time as time_module
from datetime import date, datetime, time, timedelta, timezone
from pathlib import Path
from tempfile import NamedTemporaryFile

from cryptography.exceptions import InvalidTag
from cryptography.hazmat.primitives import hashes
from cryptography.hazmat.primitives.ciphers.aead import AESGCM
from cryptography.hazmat.primitives.kdf.hkdf import HKDF
from app.services.db_reads import execute_read

logger = logging.getLogger(__name__)
FORMAT = b'brawl-history-v1\0'
ANALYTICS_DAY_PAGE_COLUMNS = (
    'match_id,player_tag,match_at,mode,map_id,result,hero_used,'
    'allies,opponents,match_type,battle_uid'
)
_TIMEOUT_RETRY_DELAYS = (1.0, 2.0)
_CHECKPOINT_EVERY_DAYS = 5
_CHECKPOINT_INTERVAL_SECONDS = 60.0


def _utc(value):
    parsed = datetime.fromisoformat(value.replace('Z', '+00:00'))
    return parsed.replace(tzinfo=timezone.utc) if parsed.tzinfo is None else parsed.astimezone(timezone.utc)


def _postgrest_quote(value: str) -> str:
    escaped = str(value).replace('\\', '\\\\').replace('"', '\\"')
    return f'"{escaped}"'


def _is_missing_rpc(exc: Exception) -> bool:
    if str(getattr(exc, 'code', None)) in ('PGRST202', '404'):
        return True
    text = str(exc)
    return 'PGRST202' in text or ('analytics_history_day_page' in text and 'not found' in text.lower())


def _is_statement_timeout(exc: Exception) -> bool:
    if str(getattr(exc, 'code', None)) == '57014':
        return True
    text = str(exc)
    return '57014' in text or 'statement timeout' in text.lower()


class HistoryChanged(RuntimeError):
    """Never publish input that changed while its partitions were being read."""


class HistoryCache:
    def __init__(self, path, secret, project, columns, page_size=1000):
        self.path = Path(path)
        self.columns = columns
        self.page_size = page_size
        self._use_day_page_rpc = (columns == ANALYTICS_DAY_PAGE_COLUMNS)
        self.aad = FORMAT + project.encode() + b'\0' + columns.encode()
        key = HKDF(algorithm=hashes.SHA256(), length=32, salt=None,
                   info=self.aad).derive(secret.encode())
        self.cipher = AESGCM(key)

    def _load(self):
        try:
            raw = self.path.read_bytes()
            if not raw.startswith(FORMAT):
                raise ValueError('Unknown cache format')
            raw = raw[len(FORMAT):]
            payload = self.cipher.decrypt(raw[:12], raw[12:], self.aad)
            saved = json.loads(gzip.decompress(payload))
            if saved['version'] != 1 or not isinstance(saved['days'], dict):
                raise ValueError('Invalid cache payload')
            # JSON only; never deserialize executable objects from Actions caches.
            for day, entry in saved['days'].items():
                date.fromisoformat(day)
                if not isinstance(entry['revision'], str) or not isinstance(entry['rows'], list):
                    raise ValueError('Invalid day partition')
                if any(not isinstance(row, dict) or set(row) != set(self.columns.split(','))
                       or str(row['match_at'])[:10] != day for row in entry['rows']):
                    raise ValueError('Invalid cached rows')
            return saved['days']
        except FileNotFoundError:
            return {}
        except (InvalidTag, ValueError, KeyError, TypeError, OSError, EOFError):
            logger.warning('History cache unavailable or invalid; rebuilding from the database')
            return {}

    def _save(self, days):
        data = gzip.compress(json.dumps({'version': 1, 'days': days},
                                       separators=(',', ':')).encode(), mtime=0)
        nonce = os.urandom(12)
        encrypted = FORMAT + nonce + self.cipher.encrypt(nonce, data, self.aad)
        self.path.parent.mkdir(parents=True, exist_ok=True)
        temporary = None
        try:
            with NamedTemporaryFile(dir=self.path.parent, delete=False) as handle:
                temporary = Path(handle.name)
                handle.write(encrypted)
            temporary.replace(self.path)
        finally:
            if temporary is not None:
                temporary.unlink(missing_ok=True)

    @staticmethod
    def _manifest(client, first_day):
        result = execute_read(client.rpc('analytics_history_manifest', {
            'p_first_day': first_day.isoformat(),
        })).data
        if not isinstance(result, dict) or result.get('version') != 1:
            raise ValueError('History manifest is unavailable')
        days = result['days']
        if not isinstance(days, dict):
            raise ValueError('Invalid history manifest')
        for day, revision in days.items():
            date.fromisoformat(day)
            if not isinstance(revision, str):
                raise ValueError('Invalid history revision')
        return days

    def _query_day_page(self, client, start: datetime, end: datetime, last_cursor: tuple[str, str] | None):
        if self._use_day_page_rpc and hasattr(client, 'rpc'):
            params = {
                'p_start': start.replace(tzinfo=None).isoformat(),
                'p_end': end.replace(tzinfo=None).isoformat(),
                'p_after_at': last_cursor[0] if last_cursor is not None else None,
                'p_after_id': last_cursor[1] if last_cursor is not None else None,
                'p_limit': self.page_size,
            }
            try:
                return execute_read(client.rpc('analytics_history_day_page', params)).data or []
            except Exception as exc:
                if not _is_missing_rpc(exc):
                    raise
                logger.info('analytics_history_day_page RPC unavailable; falling back to table pagination')
                self._use_day_page_rpc = False

        lower_bound = last_cursor[0] if last_cursor is not None else start.isoformat()
        query = (client.table('match_raw_history').select(self.columns)
                 .gte('match_at', lower_bound).lt('match_at', end.isoformat())
                 .order('match_at').order('match_id').limit(self.page_size))
        if last_cursor is not None:
            last_at, last_id = last_cursor
            query = query.or_(
                f'match_at.gt.{_postgrest_quote(last_at)},'
                f'match_id.gt.{_postgrest_quote(last_id)}'
            )
        return execute_read(query).data or []

    def _read_day(self, client, day):
        start = datetime.combine(date.fromisoformat(day), time(), timezone.utc)
        end = start + timedelta(days=1)
        rows = []
        last_cursor: tuple[str, str] | None = None
        seen_cursors: set[tuple[str, str]] = set()
        while True:
            page = None
            for attempt in range(len(_TIMEOUT_RETRY_DELAYS) + 1):
                try:
                    page = self._query_day_page(client, start, end, last_cursor)
                    break
                except Exception as exc:
                    if not _is_statement_timeout(exc) or attempt >= len(_TIMEOUT_RETRY_DELAYS):
                        raise
                    delay = _TIMEOUT_RETRY_DELAYS[attempt]
                    logger.warning(
                        'History day %s page timed out; retrying in %.1fs (%s/%s)',
                        day, delay, attempt + 1, len(_TIMEOUT_RETRY_DELAYS),
                    )
                    time_module.sleep(delay)
            rows.extend(page)
            if len(page) < self.page_size:
                return rows
            next_at = page[-1].get('match_at')
            next_id = page[-1].get('match_id')
            cursor = (next_at, next_id)
            if not next_at or not next_id or cursor == last_cursor or cursor in seen_cursors:
                raise ValueError('History pagination did not advance')
            seen_cursors.add(cursor)
            last_cursor = cursor

    def _checkpoint_verified(self, client, first_day, saved, downloaded):
        """Persist newly downloaded days whose manifest revision is still unchanged."""
        if not downloaded:
            return False
        try:
            current = self._manifest(client, first_day)
        except Exception:
            return False
        merged = dict(saved)
        updated = 0
        for day, entry in downloaded.items():
            if current.get(day) == entry['revision']:
                merged[day] = entry
                updated += 1
        if updated == 0:
            return False
        self._save(merged)
        saved.clear()
        saved.update(merged)
        logger.info('Checkpointed %s verified history day partitions', updated)
        return True

    def fetch(self, client, threshold):
        """Refresh changed days, verify revisions, then apply the exact 60-day cutoff."""
        saved = self._load()
        first_day = threshold.date()
        # Verify before any raw reads. A missing migration is handled by the caller.
        manifest = self._manifest(client, first_day)
        fetched = 0
        for attempt in range(3):
            stale_days = [
                day for day, revision in sorted(manifest.items())
                if saved.get(day) is None or saved[day]['revision'] != revision
            ]
            if attempt == 0:
                logger.info('Refreshing %s of %s history day partitions',
                            len(stale_days), len(manifest))
            candidate = {}
            downloaded = {}
            last_checkpoint = time_module.monotonic()
            try:
                for day, revision in sorted(manifest.items()):
                    entry = saved.get(day)
                    if entry is None or entry['revision'] != revision:
                        entry = {'revision': revision, 'rows': self._read_day(client, day)}
                        fetched += len(entry['rows'])
                        downloaded[day] = entry
                        now = time_module.monotonic()
                        if (len(downloaded) >= _CHECKPOINT_EVERY_DAYS
                                or (now - last_checkpoint) >= _CHECKPOINT_INTERVAL_SECONDS):
                            if self._checkpoint_verified(client, first_day, saved, downloaded):
                                downloaded.clear()
                                last_checkpoint = now
                    candidate[day] = entry
            except BaseException:
                self._checkpoint_verified(client, first_day, saved, downloaded)
                raise
            after = self._manifest(client, first_day)
            if after == manifest:
                self._save(candidate)
                rows = [row for entry in candidate.values() for row in entry['rows']
                        if _utc(row['match_at']) >= threshold]
                rows.sort(key=lambda row: row['match_id'])
                logger.info('History input: %s rows, %s downloaded, %s day partitions',
                            len(rows), fetched, len(candidate))
                return rows
            # Validated partitions are reusable on retry; changed revisions are not.
            saved, manifest = candidate, after
        raise HistoryChanged('History changed during all three reads; keeping the previous analytics snapshot')
