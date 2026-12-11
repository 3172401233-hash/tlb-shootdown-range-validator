"""Generation-fenced TLB range shootdown validator.

The package is a deterministic, standard-library-only model of virtual-memory
remapping under live migration, huge-page splitting and CPU hotplug.  It is
not a hypervisor driver: it makes the ordering and fencing rules executable
so that regressions can be reproduced without real virtualization hardware.
"""

__version__ = "0.1.0"


from .errors import TlbValidatorError, CapacityExceeded, ProtocolViolation
from .models import (
    CpuStatus,
    InvalidationState,
    MappingState,
    QuarantineReason,
    ResourceLimits,
)

__all__ = [
    "__version__",
    "TlbValidatorError",
    "CapacityExceeded",
    "ProtocolViolation",
    "CpuStatus",
    "InvalidationState",
    "MappingState",
    "QuarantineReason",
    "ResourceLimits",
]
