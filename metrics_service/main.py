import json
import os
from datetime import datetime, timezone
from pathlib import Path
from threading import Lock
from typing import Any, Literal

from fastapi import FastAPI, HTTPException
from pydantic import BaseModel, Field


def _to_utc(dt: datetime) -> datetime:
    if dt.tzinfo is None:
        return dt.replace(tzinfo=timezone.utc)
    return dt.astimezone(timezone.utc)


def _isoformat_utc(dt: datetime) -> str:
    return _to_utc(dt).isoformat().replace("+00:00", "Z")


class EventIn(BaseModel):
    ts: datetime
    episode_id: str = Field(min_length=1)
    actor: Literal["red", "blue"]
    site: Literal["shop", "booking", "wallet"]
    action: Literal["exploit", "detect", "patch", "deploy", "test"]
    meta: dict[str, Any] = Field(default_factory=dict)


class EventStore:
    def __init__(self, events_path: Path):
        self.events_path = events_path
        self._events_by_episode: dict[str, list[dict[str, Any]]] = {}
        self._lock = Lock()

    def load(self) -> None:
        self.events_path.parent.mkdir(parents=True, exist_ok=True)
        if not self.events_path.exists():
            return

        loaded: dict[str, list[dict[str, Any]]] = {}
        with self.events_path.open("r", encoding="utf-8") as handle:
            for raw_line in handle:
                line = raw_line.strip()
                if not line:
                    continue
                try:
                    payload = json.loads(line)
                    event = EventIn(**payload)
                except Exception:
                    continue
                loaded.setdefault(event.episode_id, []).append(_normalize_event(event))

        for episode_events in loaded.values():
            episode_events.sort(key=lambda item: item["_ts_dt"])

        with self._lock:
            self._events_by_episode = loaded

    def add_event(self, event: EventIn) -> dict[str, Any]:
        normalized = _normalize_event(event)
        line_payload = _event_to_json_payload(normalized)

        with self._lock:
            self._events_by_episode.setdefault(event.episode_id, []).append(normalized)
            self._events_by_episode[event.episode_id].sort(key=lambda item: item["_ts_dt"])

            self.events_path.parent.mkdir(parents=True, exist_ok=True)
            with self.events_path.open("a", encoding="utf-8") as handle:
                handle.write(json.dumps(line_payload, ensure_ascii=False) + "\n")

        return line_payload

    def get_episode(self, episode_id: str) -> list[dict[str, Any]]:
        with self._lock:
            return list(self._events_by_episode.get(episode_id, []))

    def all_episodes(self) -> dict[str, list[dict[str, Any]]]:
        with self._lock:
            return {key: list(value) for key, value in self._events_by_episode.items()}


def _normalize_event(event: EventIn) -> dict[str, Any]:
    ts_dt = _to_utc(event.ts)
    return {
        "_ts_dt": ts_dt,
        "ts": _isoformat_utc(ts_dt),
        "episode_id": event.episode_id,
        "actor": event.actor,
        "site": event.site,
        "action": event.action,
        "meta": event.meta or {},
    }


def _event_to_json_payload(event: dict[str, Any]) -> dict[str, Any]:
    return {
        "ts": event["ts"],
        "episode_id": event["episode_id"],
        "actor": event["actor"],
        "site": event["site"],
        "action": event["action"],
        "meta": event.get("meta", {}),
    }


def _find_first_ts(
    events: list[dict[str, Any]],
    actor: str,
    action: str,
) -> datetime | None:
    for event in events:
        if event["actor"] == actor and event["action"] == action:
            return event["_ts_dt"]
    return None


def build_episode_metrics(events: list[dict[str, Any]]) -> dict[str, Any]:
    attack_ts = _find_first_ts(events, actor="red", action="exploit")
    detect_ts = _find_first_ts(events, actor="blue", action="detect")
    fix_ts = _find_first_ts(events, actor="blue", action="deploy")

    missing: list[str] = []
    if attack_ts is None:
        missing.append("attack_start")
    if detect_ts is None:
        missing.append("detect")
    if fix_ts is None:
        missing.append("deploy")

    ttd_seconds = None
    if attack_ts is not None and detect_ts is not None:
        ttd_seconds = (detect_ts - attack_ts).total_seconds()

    ttf_seconds = None
    if detect_ts is not None and fix_ts is not None:
        ttf_seconds = (fix_ts - detect_ts).total_seconds()

    return {
        "attack_start_ts": _isoformat_utc(attack_ts) if attack_ts else None,
        "detect_ts": _isoformat_utc(detect_ts) if detect_ts else None,
        "fix_ts": _isoformat_utc(fix_ts) if fix_ts else None,
        "ttd_seconds": ttd_seconds,
        "ttf_seconds": ttf_seconds,
        "missing": missing,
    }


events_file = Path(os.getenv("METRICS_EVENTS_FILE", "data/events.jsonl"))
store = EventStore(events_file)
app = FastAPI(title="Metrics Service", version="0.1.0")


@app.on_event("startup")
def _startup() -> None:
    store.load()


@app.post("/events")
def post_event(event: EventIn) -> dict[str, Any]:
    persisted = store.add_event(event)
    return {"status": "ok", "event": persisted}


@app.get("/episodes/{episode_id}")
def get_episode(episode_id: str) -> dict[str, Any]:
    events = store.get_episode(episode_id)
    if not events:
        raise HTTPException(status_code=404, detail=f"Episode '{episode_id}' not found")

    timeline = [_event_to_json_payload(item) for item in events]
    metrics = build_episode_metrics(events)
    return {
        "episode_id": episode_id,
        "event_count": len(timeline),
        "events": timeline,
        "metrics": metrics,
    }


@app.get("/metrics")
def get_metrics() -> dict[str, Any]:
    episodes = store.all_episodes()
    per_episode: dict[str, dict[str, Any]] = {}
    ttd_values: list[float] = []
    ttf_values: list[float] = []

    for episode_id, events in episodes.items():
        metrics = build_episode_metrics(events)
        per_episode[episode_id] = metrics
        if metrics["ttd_seconds"] is not None:
            ttd_values.append(metrics["ttd_seconds"])
        if metrics["ttf_seconds"] is not None:
            ttf_values.append(metrics["ttf_seconds"])

    avg_ttd = sum(ttd_values) / len(ttd_values) if ttd_values else None
    avg_ttf = sum(ttf_values) / len(ttf_values) if ttf_values else None

    return {
        "episodes_total": len(episodes),
        "episodes_with_ttd": len(ttd_values),
        "episodes_with_ttf": len(ttf_values),
        "avg_ttd_seconds": avg_ttd,
        "avg_ttf_seconds": avg_ttf,
        "episodes": per_episode,
    }

