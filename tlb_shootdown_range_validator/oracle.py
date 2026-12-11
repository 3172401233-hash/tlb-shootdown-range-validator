from __future__ import annotations

from typing import Any

from .models import (
    FaultKind,
    FrameOwnership,
    MappingDescriptor,
    MemoryAccess,
    FaultSample,
)


def inspect_completed_access(
    access: MemoryAccess,
    frame: FrameOwnership | None,
    current_mapping: MappingDescriptor | None,
    *,
    sample_id: str,
) -> list[FaultSample]:
    """Check one completed access against current ownership and mapping.

    The oracle is intentionally independent of the coordinator's completion
    logic.  It only compares the translation generation used by the access with
    the physical owner and published mapping at the access effect time.
    """
    faults: list[FaultSample] = []
    evidence: dict[str, Any] = {
        "access_id": access.access_id,
        "cpu_id": access.cpu_id,
        "cpu_generation": access.cpu_generation,
        "range": access.range_key.label(),
        "address": hex(access.address),
        "kind": access.kind.value,
        "used_fingerprint": access.used_fingerprint,
        "access_mapping_epoch": access.mapping_epoch,
        "access_owner_epoch": access.owner_epoch,
        "frame_id": access.frame_id,
        "completed_at_ms": access.completed_at_ms,
    }

    if frame is not None:
        evidence.update(
            {
                "current_frame_tenant": frame.tenant_id,
                "current_frame_owner_epoch": frame.owner_epoch,
                "current_frame_page_size": frame.page_size,
                "current_frame_state": frame.state.value,
                "access_effective_tenant": access.effective_tenant,
                "access_effective_owner_epoch": access.effective_owner_epoch,
            }
        )
        owner_changed = (
            frame.tenant_id != access.effective_tenant
            or frame.owner_epoch != access.effective_owner_epoch
        )
        if owner_changed:
            kind = (
                FaultKind.CROSS_TENANT_WRITE
                if access.kind.value == "write"
                else FaultKind.OLD_MAPPING_READ
            )
            title = "旧代次访问落在已复用的新租户页面"
            detail = (
                f"{access.kind.value} access {access.access_id} used "
                f"{access.effective_tenant}@epoch{access.effective_owner_epoch}; "
                f"frame {access.frame_id} is now {frame.tenant_id}@epoch"
                f"{frame.owner_epoch}"
            )
            faults.append(
                FaultSample(
                    sample_id=sample_id,
                    kind=kind,
                    severity="critical",
                    at_ms=access.completed_at_ms or access.at_ms,
                    vm_id=access.range_key.vm_id,
                    title=title,
                    detail=detail,
                    evidence=evidence,
                    detected_by="memory-oracle",
                    action="violation_recorded",
                )
            )

    if current_mapping is not None and access.completed_at_ms is not None:
        published_at = current_mapping.published_at_ms
        newer_published = (
            published_at is not None
            and access.completed_at_ms >= published_at
            and access.mapping_epoch < current_mapping.mapping_epoch
        )
        if newer_published and not faults:
            faults.append(
                FaultSample(
                    sample_id=f"{sample_id}-generation",
                    kind=FaultKind.OLD_MAPPING_READ,
                    severity="critical",
                    at_ms=access.completed_at_ms,
                    vm_id=access.range_key.vm_id,
                    title="旧映射在新映射发布后仍产生访问效果",
                    detail=(
                        f"access {access.access_id} used mapping epoch "
                        f"{access.mapping_epoch}; current mapping epoch is "
                        f"{current_mapping.mapping_epoch}, published at "
                        f"{published_at}ms and access completed at "
                        f"{access.completed_at_ms}ms"
                    ),
                    evidence={
                        **evidence,
                        "current_mapping_epoch": current_mapping.mapping_epoch,
                        "current_page_size": current_mapping.page_size,
                        "published_at_ms": published_at,
                    },
                    detected_by="memory-oracle",
                    action="violation_recorded",
                )
            )

        geometry_changed = (
            current_mapping.page_size != access.page_size
            and access.completed_at_ms >= (published_at or 0.0)
            and access.mapping_epoch < current_mapping.mapping_epoch
        )
        if geometry_changed:
            faults.append(
                FaultSample(
                    sample_id=f"{sample_id}-geometry",
                    kind=FaultKind.PAGE_SIZE_CARRY_OVER,
                    severity="critical",
                    at_ms=access.completed_at_ms,
                    vm_id=access.range_key.vm_id,
                    title="页大小代次变化后旧几何翻译仍生效",
                    detail=(
                        f"access used page size {access.page_size}; current "
                        f"mapping uses {current_mapping.page_size}"
                    ),
                    evidence={
                        **evidence,
                        "current_page_size": current_mapping.page_size,
                    },
                    detected_by="memory-oracle",
                    action="violation_recorded",
                )
            )

    return faults
