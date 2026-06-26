#!/usr/bin/env python3
"""
CTFd Dynamic Cloner

Clone all visible/authorized challenges from a CTFd instance using a valid CTFd token.

Output layout:
    <out>/<category>/<challenge title>/
        descript.md
        <given files directly here>

Notes:
- This tool does not bypass permissions. It only downloads challenges/files visible to the provided token.
- Category names are taken dynamically from each challenge's API data.
- No metadata.json is generated. Human-readable information is written to descript.md.
"""

from __future__ import annotations

import argparse
import concurrent.futures
import hashlib
import html
import json
import logging
import os
import re
import shutil
import sys
import time
from dataclasses import dataclass, field
from datetime import datetime, timezone
from pathlib import Path
from typing import Any, Dict, Iterable, List, Optional, Sequence, Tuple
from urllib.parse import unquote, urljoin, urlparse

try:
    import requests
    from requests import Response, Session
except ImportError as exc:  # pragma: no cover
    print("Missing dependency: requests. Install with: pip install -r requirements.txt", file=sys.stderr)
    raise


WINDOWS_RESERVED_NAMES = {
    "CON", "PRN", "AUX", "NUL",
    *(f"COM{i}" for i in range(1, 10)),
    *(f"LPT{i}" for i in range(1, 10)),
}

UNSAFE_FS_CHARS = r'<>:"/\\|?*\x00-\x1f'
DEFAULT_TIMEOUT = 20
DEFAULT_RETRIES = 3
DEFAULT_WORKERS = 4
README_FILENAME = "descript.md"


@dataclass
class DownloadItem:
    challenge_id: int
    challenge_name: str
    category: str
    challenge_dir: Path
    source_url: str
    filename: str
    raw: Any = field(default_factory=dict)
    sha1sum: Optional[str] = None


@dataclass
class CloneStats:
    total_challenges: int = 0
    challenge_success: int = 0
    challenge_failed: int = 0
    files_found: int = 0
    files_downloaded: int = 0
    files_skipped: int = 0
    files_failed: int = 0
    warnings: int = 0


class CTFdCloneError(RuntimeError):
    pass


class CTFdClient:
    def __init__(
        self,
        base_url: str,
        token: str,
        auth_style: str = "token",
        site_password: Optional[str] = None,
        timeout: int = DEFAULT_TIMEOUT,
        retries: int = DEFAULT_RETRIES,
        verify_tls: bool = True,
    ) -> None:
        self.base_url = base_url.rstrip("/")
        self.api_url = f"{self.base_url}/api/v1"
        self.timeout = timeout
        self.retries = retries
        self.session: Session = requests.Session()
        self.session.verify = verify_tls
        self.session.headers.update({
            "User-Agent": "ctfd-dynamic-cloner/1.0",
            "Accept": "application/json, */*",
        })

        if auth_style == "token":
            self.session.headers["Authorization"] = f"Token {token}"
        elif auth_style == "bearer":
            self.session.headers["Authorization"] = f"Bearer {token}"
        elif auth_style == "raw":
            self.session.headers["Authorization"] = token
        else:
            raise ValueError(f"Unsupported auth style: {auth_style}")

        if site_password:
            self.session.cookies.set("site_password", site_password, domain=urlparse(self.base_url).hostname)

    def request(self, method: str, url_or_path: str, **kwargs: Any) -> Response:
        url = self._absolute_url(url_or_path)
        last_error: Optional[BaseException] = None

        for attempt in range(1, self.retries + 1):
            try:
                response = self.session.request(method, url, timeout=self.timeout, **kwargs)

                # Retry transient server/rate-limit errors.
                if response.status_code in {429, 500, 502, 503, 504} and attempt < self.retries:
                    delay = self._retry_delay(attempt, response)
                    logging.warning("Transient HTTP %s for %s. Retrying in %.1fs", response.status_code, url, delay)
                    time.sleep(delay)
                    continue

                return response
            except requests.RequestException as exc:
                last_error = exc
                if attempt >= self.retries:
                    break
                delay = self._retry_delay(attempt, None)
                logging.warning("Network error for %s: %s. Retrying in %.1fs", url, exc, delay)
                time.sleep(delay)

        raise CTFdCloneError(f"Request failed after {self.retries} tries: {url}: {last_error}")

    def get_json(self, path: str) -> Any:
        response = self.request("GET", path)
        if response.status_code == 401:
            raise CTFdCloneError("Unauthorized: token is invalid or missing permission")
        if response.status_code == 403:
            raise CTFdCloneError("Forbidden: token does not have access to this resource")
        if not response.ok:
            raise CTFdCloneError(f"HTTP {response.status_code}: {response.text[:300]}")

        try:
            payload = response.json()
        except ValueError as exc:
            raise CTFdCloneError(f"Invalid JSON response from {path}") from exc

        if isinstance(payload, dict) and payload.get("success") is False:
            raise CTFdCloneError(f"CTFd API returned success=false: {payload}")
        return payload

    def list_challenges(self) -> List[Dict[str, Any]]:
        payload = self.get_json("/challenges")
        data = _extract_data(payload)
        if not isinstance(data, list):
            raise CTFdCloneError("Unexpected /challenges response: data is not a list")
        return [x for x in data if isinstance(x, dict)]

    def get_challenge(self, challenge_id: int) -> Dict[str, Any]:
        payload = self.get_json(f"/challenges/{challenge_id}")
        data = _extract_data(payload)
        if not isinstance(data, dict):
            raise CTFdCloneError(f"Unexpected challenge detail response for id={challenge_id}")
        return data

    def get_challenge_files_endpoint(self, challenge_id: int) -> List[Any]:
        """Best-effort call to the explicit challenge files endpoint.

        Some CTFd deployments/plugins expose files on challenge details only; some expose this
        endpoint to admins only. Failure here is non-fatal.
        """
        try:
            payload = self.get_json(f"/challenges/{challenge_id}/files")
            data = _extract_data(payload)
            return data if isinstance(data, list) else []
        except Exception as exc:
            logging.debug("Could not read /challenges/%s/files: %s", challenge_id, exc)
            return []

    def resolve_url(self, maybe_relative_url: str) -> str:
        return urljoin(self.base_url + "/", maybe_relative_url)

    def _absolute_url(self, url_or_path: str) -> str:
        if url_or_path.startswith("http://") or url_or_path.startswith("https://"):
            return url_or_path
        if not url_or_path.startswith("/"):
            url_or_path = "/" + url_or_path
        return self.api_url + url_or_path

    @staticmethod
    def _retry_delay(attempt: int, response: Optional[Response]) -> float:
        if response is not None:
            retry_after = response.headers.get("Retry-After")
            if retry_after:
                try:
                    return min(float(retry_after), 30.0)
                except ValueError:
                    pass
        return min(2 ** (attempt - 1), 10) + 0.1 * attempt


def _extract_data(payload: Any) -> Any:
    if isinstance(payload, dict) and "data" in payload:
        return payload["data"]
    return payload


def safe_name(name: Any, fallback: str, max_len: int = 120) -> str:
    """Make a filesystem-safe name while keeping it human-readable."""
    text = str(name if name not in {None, ""} else fallback)
    text = html.unescape(text).strip()
    text = text.replace("\u2215", "-")
    text = text.replace("\u2044", "-")
    text = re.sub(f"[{UNSAFE_FS_CHARS}]", "-", text)
    text = re.sub(r"\s+", " ", text).strip(" .")
    text = re.sub(r"-+", "-", text).strip("-")
    if not text:
        text = fallback
    if len(text) > max_len:
        text = text[:max_len].rstrip(" .-")
    if text.upper() in WINDOWS_RESERVED_NAMES:
        text = f"{text}_"
    return text


def unique_path(path: Path) -> Path:
    """Return a non-existing path by adding ' - 2', ' - 3', ... if needed."""
    if not path.exists():
        return path

    if path.is_dir() or path.suffix == "":
        base = path.name
        parent = path.parent
        for i in range(2, 10_000):
            candidate = parent / f"{base} - {i}"
            if not candidate.exists():
                return candidate
    else:
        parent = path.parent
        stem = path.stem
        suffix = path.suffix
        for i in range(2, 10_000):
            candidate = parent / f"{stem}_{i}{suffix}"
            if not candidate.exists():
                return candidate
    raise CTFdCloneError(f"Could not find unique path for {path}")


def stable_challenge_dir(out_dir: Path, category: str, title: str, challenge_id: int) -> Path:
    """Build challenge path using category/title; add id suffix only if same title already exists."""
    category_name = safe_name(category, "Uncategorized")
    challenge_name = safe_name(title, f"challenge-{challenge_id}")
    base = out_dir / category_name / challenge_name

    # If a previous run already created this exact challenge dir, reuse it.
    marker = base / ".ctfd_challenge_id"
    if marker.exists():
        try:
            if marker.read_text(encoding="utf-8").strip() == str(challenge_id):
                return base
        except OSError:
            pass

    if not base.exists():
        return base

    # Same display title but different challenge. Avoid collisions without numbering everything.
    candidate = out_dir / category_name / f"{challenge_name} - id {challenge_id}"
    return candidate


def normalize_category(challenge: Dict[str, Any]) -> str:
    category = challenge.get("category") or challenge.get("category_name")
    if isinstance(category, dict):
        category = category.get("name") or category.get("title")
    return str(category or "Uncategorized")


def challenge_title(challenge: Dict[str, Any], fallback_id: int) -> str:
    return str(challenge.get("name") or challenge.get("title") or f"challenge-{fallback_id}")


def sort_challenges(challenges: Sequence[Dict[str, Any]]) -> List[Dict[str, Any]]:
    def key(ch: Dict[str, Any]) -> Tuple[str, int, str]:
        category = normalize_category(ch).lower()
        cid = int(ch.get("id") or 0)
        title = challenge_title(ch, cid).lower()
        return category, cid, title

    return sorted(challenges, key=key)


def markdown_escape_text(value: Any) -> str:
    if value is None:
        return ""
    if isinstance(value, (dict, list)):
        return json.dumps(value, ensure_ascii=False, indent=2)
    return str(value)


def write_challenge_readme(challenge_dir: Path, detail: Dict[str, Any], files: List[Any]) -> None:
    cid = int(detail.get("id") or 0)
    title = challenge_title(detail, cid)
    category = normalize_category(detail)
    description = markdown_escape_text(detail.get("description") or detail.get("body") or "")
    connection = markdown_escape_text(detail.get("connection_info") or detail.get("connection") or "")
    value = detail.get("value", "")
    ctype = detail.get("type", "")
    state = detail.get("state", "")
    solves = detail.get("solves", "")
    tags = detail.get("tags") or []
    hints = detail.get("hints") or []

    lines: List[str] = []
    lines.append(f"# {title}\n")
    lines.append("## Info\n")
    lines.append(f"- ID: {cid}\n")
    lines.append(f"- Category: {category}\n")
    if value != "":
        lines.append(f"- Value: {value}\n")
    if ctype != "":
        lines.append(f"- Type: {ctype}\n")
    if state != "":
        lines.append(f"- State: {state}\n")
    if solves != "":
        lines.append(f"- Solves: {solves}\n")

    if tags:
        pretty_tags = []
        for tag in tags:
            if isinstance(tag, dict):
                pretty_tags.append(str(tag.get("value") or tag.get("name") or tag))
            else:
                pretty_tags.append(str(tag))
        lines.append(f"- Tags: {', '.join(pretty_tags)}\n")

    lines.append("\n## Description\n\n")
    lines.append(description.strip() or "_No description provided._")
    lines.append("\n")

    if connection:
        lines.append("\n## Connection\n\n")
        lines.append("```text\n")
        lines.append(connection.strip())
        lines.append("\n```\n")

    if hints:
        lines.append("\n## Hints\n\n")
        for idx, hint in enumerate(hints, start=1):
            if isinstance(hint, dict):
                content = hint.get("content") or hint.get("title") or hint
                cost = hint.get("cost")
                if cost is not None:
                    lines.append(f"### Hint {idx} — cost {cost}\n\n")
                else:
                    lines.append(f"### Hint {idx}\n\n")
                lines.append(markdown_escape_text(content).strip())
                lines.append("\n\n")
            else:
                lines.append(f"- {hint}\n")

    lines.append("\n## Given Files\n\n")
    normalized = normalize_file_entries(files)
    if normalized:
        for item in normalized:
            filename = infer_filename(item, fallback="download")
            lines.append(f"- `{filename}`\n")
    else:
        lines.append("_No given files found._\n")

    lines.append("\n---\n")
    lines.append(f"Exported at: {datetime.now(timezone.utc).isoformat()}\n")

    readme_path = challenge_dir / README_FILENAME
    readme_path.write_text("".join(lines), encoding="utf-8")


def normalize_file_entries(files: List[Any]) -> List[Any]:
    seen = set()
    normalized: List[Any] = []
    for file_entry in files:
        key = json.dumps(file_entry, sort_keys=True, ensure_ascii=False, default=str) if isinstance(file_entry, dict) else str(file_entry)
        if key in seen:
            continue
        seen.add(key)
        normalized.append(file_entry)
    return normalized


def extract_file_url(file_entry: Any) -> Optional[str]:
    if isinstance(file_entry, str):
        return file_entry
    if not isinstance(file_entry, dict):
        return None

    for key in ("url", "href", "location", "path", "file", "download", "download_url"):
        value = file_entry.get(key)
        if isinstance(value, str) and value.strip():
            return value.strip()

    # Some plugins nest file information.
    for key in ("data", "file"):
        value = file_entry.get(key)
        if isinstance(value, dict):
            nested = extract_file_url(value)
            if nested:
                return nested

    return None


def infer_filename(file_entry: Any, fallback: str = "download") -> str:
    if isinstance(file_entry, dict):
        for key in ("name", "filename", "title", "display_name"):
            value = file_entry.get(key)
            if isinstance(value, str) and value.strip():
                return safe_filename(value)

    url = extract_file_url(file_entry)
    if url:
        parsed = urlparse(url)
        candidate = unquote(Path(parsed.path).name)
        if candidate:
            return safe_filename(candidate)

    return safe_filename(fallback)


def safe_filename(name: str) -> str:
    clean = safe_name(name, "download", max_len=180)
    if clean == README_FILENAME:
        return "README.given.md"
    if clean in {".ctfd_challenge_id", "clone.log", "errors.log"}:
        return f"{clean}.given"
    return clean


def collect_challenge_files(client: CTFdClient, challenge_id: int, detail: Dict[str, Any]) -> List[Any]:
    files: List[Any] = []

    for key in ("files", "attachments", "downloads"):
        value = detail.get(key)
        if isinstance(value, list):
            files.extend(value)
        elif isinstance(value, str) and value.strip():
            files.append(value)

    # Best effort endpoint. Non-fatal if not supported by deployment/permissions.
    endpoint_files = client.get_challenge_files_endpoint(challenge_id)
    files.extend(endpoint_files)

    return normalize_file_entries(files)


def make_download_items(
    client: CTFdClient,
    challenge_id: int,
    detail: Dict[str, Any],
    challenge_dir: Path,
    files: List[Any],
) -> List[DownloadItem]:
    category = normalize_category(detail)
    title = challenge_title(detail, challenge_id)
    items: List[DownloadItem] = []
    for index, file_entry in enumerate(normalize_file_entries(files), start=1):
        file_url = extract_file_url(file_entry)
        if not file_url:
            logging.warning("Challenge %s has an unrecognized file entry: %r", challenge_id, file_entry)
            continue
        source_url = client.resolve_url(file_url)
        filename = infer_filename(file_entry, fallback=f"download-{index}")
        sha1sum = file_entry.get("sha1sum") if isinstance(file_entry, dict) else None
        if not sha1sum and isinstance(file_entry, dict):
            sha1sum = file_entry.get("sha1") or file_entry.get("hash")
        items.append(DownloadItem(
            challenge_id=challenge_id,
            challenge_name=title,
            category=category,
            challenge_dir=challenge_dir,
            source_url=source_url,
            filename=filename,
            raw=file_entry,
            sha1sum=str(sha1sum) if sha1sum else None,
        ))
    return items


def download_one_file(
    client: CTFdClient,
    item: DownloadItem,
    overwrite: bool = False,
    keep_partials: bool = False,
) -> Tuple[str, DownloadItem, Optional[str]]:
    """Download a file. Return status: downloaded/skipped/failed."""
    try:
        item.challenge_dir.mkdir(parents=True, exist_ok=True)
        target = item.challenge_dir / item.filename

        # Avoid colliding with README or existing files. If target exists and belongs to previous run,
        # skip unless overwrite. If overwrite is true, rewrite same target.
        if target.exists() and not overwrite:
            return "skipped", item, None

        if target.exists() and overwrite:
            final_target = target
        else:
            final_target = unique_path(target)

        temp_target = final_target.with_name(final_target.name + ".part")
        response = client.request("GET", item.source_url, stream=True, allow_redirects=True)
        if response.status_code in {401, 403}:
            return "failed", item, f"HTTP {response.status_code}: no permission for file"
        if response.status_code == 404:
            return "failed", item, "HTTP 404: file not found"
        if not response.ok:
            return "failed", item, f"HTTP {response.status_code}: {response.text[:200]}"

        sha1 = hashlib.sha1()
        with open(temp_target, "wb") as f:
            for chunk in response.iter_content(chunk_size=1024 * 128):
                if not chunk:
                    continue
                f.write(chunk)
                sha1.update(chunk)

        if item.sha1sum:
            actual = sha1.hexdigest().lower()
            expected = item.sha1sum.lower()
            if actual != expected:
                if not keep_partials:
                    temp_target.unlink(missing_ok=True)
                return "failed", item, f"sha1 mismatch: expected {expected}, got {actual}"

        temp_target.replace(final_target)
        item.filename = final_target.name
        return "downloaded", item, None
    except Exception as exc:
        try:
            if not keep_partials:
                for partial in item.challenge_dir.glob("*.part"):
                    partial.unlink(missing_ok=True)
        except Exception:
            pass
        return "failed", item, str(exc)


def setup_logging(out_dir: Path, verbose: bool = False) -> None:
    out_dir.mkdir(parents=True, exist_ok=True)
    log_level = logging.DEBUG if verbose else logging.INFO
    logger = logging.getLogger()
    logger.setLevel(log_level)
    logger.handlers.clear()

    formatter = logging.Formatter("%(asctime)s [%(levelname)s] %(message)s")

    console = logging.StreamHandler(sys.stdout)
    console.setLevel(log_level)
    console.setFormatter(logging.Formatter("[%(levelname)s] %(message)s"))
    logger.addHandler(console)

    file_handler = logging.FileHandler(out_dir / "clone.log", encoding="utf-8")
    file_handler.setLevel(logging.DEBUG)
    file_handler.setFormatter(formatter)
    logger.addHandler(file_handler)


def append_error(out_dir: Path, message: str, payload: Optional[Dict[str, Any]] = None) -> None:
    error_path = out_dir / "errors.log"
    record = {
        "time": datetime.now(timezone.utc).isoformat(),
        "message": message,
        "payload": payload or {},
    }
    with error_path.open("a", encoding="utf-8") as f:
        f.write(json.dumps(record, ensure_ascii=False) + "\n")


def write_root_readme(out_dir: Path, source_url: str, exported: List[Dict[str, Any]], stats: CloneStats) -> None:
    by_category: Dict[str, int] = {}
    for entry in exported:
        by_category[entry["category"]] = by_category.get(entry["category"], 0) + 1

    lines: List[str] = []
    lines.append("# CTFd Export\n\n")
    lines.append(f"Source: `{source_url}`  \n")
    lines.append(f"Exported at: `{datetime.now(timezone.utc).isoformat()}`\n\n")

    lines.append("## Summary\n\n")
    lines.append(f"- Total challenges: {stats.total_challenges}\n")
    lines.append(f"- Challenges exported: {stats.challenge_success}\n")
    lines.append(f"- Challenges failed: {stats.challenge_failed}\n")
    lines.append(f"- Files found: {stats.files_found}\n")
    lines.append(f"- Files downloaded: {stats.files_downloaded}\n")
    lines.append(f"- Files skipped: {stats.files_skipped}\n")
    lines.append(f"- Files failed: {stats.files_failed}\n\n")

    lines.append("## Categories\n\n")
    if by_category:
        lines.append("| Category | Count |\n")
        lines.append("|---|---:|\n")
        for category, count in sorted(by_category.items(), key=lambda x: x[0].lower()):
            lines.append(f"| {category} | {count} |\n")
    else:
        lines.append("No challenges exported.\n")

    lines.append("\n## Challenges\n\n")
    if exported:
        lines.append("| Category | Title | Path | Files |\n")
        lines.append("|---|---|---|---:|\n")
        for entry in sorted(exported, key=lambda x: (x["category"].lower(), x["title"].lower())):
            path = Path(entry["path"])
            try:
                relative = path.relative_to(out_dir)
            except ValueError:
                relative = path
            lines.append(f"| {entry['category']} | {entry['title']} | `{relative}` | {entry['files_count']} |\n")

    (out_dir / README_FILENAME).write_text("".join(lines), encoding="utf-8")


def clone_all(args: argparse.Namespace) -> int:
    out_dir = Path(args.out).expanduser().resolve()
    setup_logging(out_dir, verbose=args.verbose)

    token = args.token
    if not token and args.token_env:
        token = os.environ.get(args.token_env)
    if not token:
        logging.error("No token provided. Use --token or --token-env.")
        return 2

    if args.clean and out_dir.exists():
        logging.warning("Cleaning output directory: %s", out_dir)
        shutil.rmtree(out_dir)
    out_dir.mkdir(parents=True, exist_ok=True)

    client = CTFdClient(
        base_url=args.url,
        token=token,
        auth_style=args.auth_style,
        site_password=args.site_password,
        timeout=args.timeout,
        retries=args.retries,
        verify_tls=not args.insecure,
    )

    stats = CloneStats()
    exported: List[Dict[str, Any]] = []
    download_items: List[DownloadItem] = []

    try:
        challenges = client.list_challenges()
    except Exception as exc:
        logging.error("Could not list challenges: %s", exc)
        append_error(out_dir, "could not list challenges", {"error": str(exc)})
        return 1

    challenges = sort_challenges(challenges)
    stats.total_challenges = len(challenges)
    logging.info("Found %s challenge(s)", stats.total_challenges)

    for challenge in challenges:
        cid = int(challenge.get("id") or 0)
        initial_title = challenge_title(challenge, cid)
        try:
            detail = client.get_challenge(cid)
            # Keep useful fields from list endpoint if detail lacks them.
            merged = {**challenge, **detail}
            title = challenge_title(merged, cid)
            category = normalize_category(merged)
            challenge_dir = stable_challenge_dir(out_dir, category, title, cid)

            if args.dry_run:
                logging.info("[DRY] %s/%s", safe_name(category, "Uncategorized"), safe_name(title, f"challenge-{cid}"))
                stats.challenge_success += 1
                continue

            challenge_dir.mkdir(parents=True, exist_ok=True)
            (challenge_dir / ".ctfd_challenge_id").write_text(str(cid), encoding="utf-8")

            files = collect_challenge_files(client, cid, merged)
            write_challenge_readme(challenge_dir, merged, files)
            items = make_download_items(client, cid, merged, challenge_dir, files)
            download_items.extend(items)
            stats.files_found += len(items)

            exported.append({
                "id": cid,
                "title": title,
                "category": category,
                "path": str(challenge_dir),
                "files_count": len(items),
            })
            stats.challenge_success += 1
            logging.info("[OK] %s/%s", category, title)
        except Exception as exc:
            stats.challenge_failed += 1
            logging.error("[FAIL] challenge %s (%s): %s", cid, initial_title, exc)
            append_error(out_dir, "challenge export failed", {
                "challenge_id": cid,
                "title": initial_title,
                "error": str(exc),
            })
            continue

    if args.dry_run:
        logging.info("Dry run finished. No files were written except logs.")
        return 0

    if download_items:
        logging.info("Downloading %s file(s) with %s worker(s)", len(download_items), args.workers)

    if args.workers <= 1:
        for item in download_items:
            status, finished_item, error = download_one_file(client, item, overwrite=args.overwrite, keep_partials=args.keep_partials)
            update_download_stats(stats, out_dir, status, finished_item, error)
    else:
        # One requests.Session is not guaranteed to be perfectly thread-safe, but works for many cases.
        # To be conservative, downloads are still wrapped by retries and failures are non-fatal.
        with concurrent.futures.ThreadPoolExecutor(max_workers=args.workers) as executor:
            futures = [
                executor.submit(download_one_file, client, item, args.overwrite, args.keep_partials)
                for item in download_items
            ]
            for future in concurrent.futures.as_completed(futures):
                status, finished_item, error = future.result()
                update_download_stats(stats, out_dir, status, finished_item, error)

    write_root_readme(out_dir, args.url, exported, stats)

    logging.info("Done")
    logging.info("Challenges: total=%s success=%s failed=%s", stats.total_challenges, stats.challenge_success, stats.challenge_failed)
    logging.info("Files: found=%s downloaded=%s skipped=%s failed=%s", stats.files_found, stats.files_downloaded, stats.files_skipped, stats.files_failed)

    if stats.challenge_failed or stats.files_failed:
        logging.warning("Some items failed. Check %s", out_dir / "errors.log")
        return 1
    return 0


def update_download_stats(stats: CloneStats, out_dir: Path, status: str, item: DownloadItem, error: Optional[str]) -> None:
    label = f"{item.category}/{item.challenge_name}/{item.filename}"
    if status == "downloaded":
        stats.files_downloaded += 1
        logging.info("[DOWNLOADED] %s", label)
    elif status == "skipped":
        stats.files_skipped += 1
        logging.info("[SKIP] %s", label)
    else:
        stats.files_failed += 1
        logging.error("[FILE FAIL] %s: %s", label, error)
        append_error(out_dir, "file download failed", {
            "challenge_id": item.challenge_id,
            "challenge_name": item.challenge_name,
            "category": item.category,
            "filename": item.filename,
            "url": item.source_url,
            "error": error,
        })


def build_parser() -> argparse.ArgumentParser:
    parser = argparse.ArgumentParser(
        description="Clone authorized CTFd challenges into dynamic category/title folders.",
        formatter_class=argparse.ArgumentDefaultsHelpFormatter,
    )
    parser.add_argument("--url", required=True, help="Base URL of the CTFd instance, e.g. https://ctf.example.com")
    parser.add_argument("--token", help="CTFd access token. Prefer --token-env for safety.")
    parser.add_argument("--token-env", help="Environment variable containing the CTFd token, e.g. CTFD_TOKEN")
    parser.add_argument("--out", default="./exported_ctf", help="Output directory")
    parser.add_argument("--auth-style", choices=["token", "bearer", "raw"], default="token", help="Authorization header style")
    parser.add_argument("--site-password", help="CTFd site password if the instance is protected by one")
    parser.add_argument("--workers", type=int, default=DEFAULT_WORKERS, help="Number of concurrent file downloads")
    parser.add_argument("--timeout", type=int, default=DEFAULT_TIMEOUT, help="HTTP timeout in seconds")
    parser.add_argument("--retries", type=int, default=DEFAULT_RETRIES, help="Retry count for transient network/server failures")
    parser.add_argument("--overwrite", action="store_true", help="Re-download and overwrite existing files")
    parser.add_argument("--clean", action="store_true", help="Delete the output directory before cloning")
    parser.add_argument("--dry-run", action="store_true", help="Print what would be cloned without downloading challenge files")
    parser.add_argument("--keep-partials", action="store_true", help="Keep .part files when downloads fail")
    parser.add_argument("--insecure", action="store_true", help="Disable TLS certificate verification")
    parser.add_argument("--verbose", action="store_true", help="Enable debug logging")
    return parser


def main(argv: Optional[Sequence[str]] = None) -> int:
    parser = build_parser()
    args = parser.parse_args(argv)

    if args.workers < 1:
        parser.error("--workers must be >= 1")
    if args.retries < 1:
        parser.error("--retries must be >= 1")
    if args.timeout < 1:
        parser.error("--timeout must be >= 1")

    return clone_all(args)


if __name__ == "__main__":
    raise SystemExit(main())
