from typing import Literal
from pydantic import BaseModel, Field

Severity = Literal["normal", "warning", "critical"]


class TelemetryFrame(BaseModel):
    timestamp: float
    src_ip: str
    dst_ip: str
    src_port: int = Field(ge=0, le=65535)
    dst_port: int = Field(ge=0, le=65535)
    protocol: str
    flags: str
    pkt_count: int = Field(ge=0)
    byte_count: int = Field(ge=0)
    syn_ratio: float = Field(ge=0.0, le=1.0)
    unique_dst_ports: int = Field(ge=0)
    anomaly_score: float = Field(ge=0.0, le=1.0)
    severity: Severity
