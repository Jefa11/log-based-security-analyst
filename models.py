from dataclasses import asdict, dataclass, field
from datetime import datetime
from typing import Any, Dict, List, Mapping, Optional


@dataclass(frozen=True)
class Event:
    source_type: str
    line_no: int
    raw_line: str
    timestamp: datetime
    host: Optional[str] = None
    user: Optional[str] = None
    src_ip: Optional[str] = None
    action: str = "unknown"
    status: Optional[Any] = None
    method: Optional[str] = None
    path: Optional[str] = None
    user_agent: Optional[str] = None
    extra: Mapping[str, Any] = field(default_factory=dict)

    def to_dict(self) -> Dict[str, Any]:
        result = asdict(self)
        result["timestamp"] = self.timestamp.isoformat()
        return result

    @classmethod
    def from_dict(cls, data: Mapping[str, Any]) -> "Event":
        value = dict(data)
        value["timestamp"] = datetime.fromisoformat(value["timestamp"])
        return cls(**value)


@dataclass(frozen=True)
class Evidence:
    rule_id: str
    event_refs: List[Dict[str, Any]] = field(default_factory=list)
    computed_values: Dict[str, Any] = field(default_factory=dict)
    parent_finding_ids: List[str] = field(default_factory=list)

    def to_dict(self) -> Dict[str, Any]:
        return asdict(self)

    @classmethod
    def from_dict(cls, data: Mapping[str, Any]) -> "Evidence":
        return cls(**dict(data))


@dataclass(frozen=True)
class Rule:
    id: str
    name: str
    description: str
    type: str
    parameters: Mapping[str, Any]
    severity: str
    mitre: Mapping[str, str]
    recommendation: str
    references: List[str] = field(default_factory=list)

    def to_dict(self) -> Dict[str, Any]:
        return asdict(self)

    @classmethod
    def from_dict(cls, data: Mapping[str, Any]) -> "Rule":
        return cls(**dict(data))


@dataclass(frozen=True)
class Finding:
    id: str
    rule_id: str
    rule_name: str
    severity: str
    title: str
    description: str
    mitre: Mapping[str, str]
    recommendation: str
    evidence: Evidence
    parent_finding_ids: List[str] = field(default_factory=list)
    timestamp: datetime = field(default_factory=datetime.now)
    metadata: Mapping[str, Any] = field(default_factory=dict)

    def to_dict(self) -> Dict[str, Any]:
        result = asdict(self)
        result["evidence"] = self.evidence.to_dict()
        result["timestamp"] = self.timestamp.isoformat()
        return result

    @classmethod
    def from_dict(cls, data: Mapping[str, Any]) -> "Finding":
        value = dict(data)
        value["timestamp"] = datetime.fromisoformat(value["timestamp"])
        value["evidence"] = Evidence.from_dict(value["evidence"])
        return cls(**value)

