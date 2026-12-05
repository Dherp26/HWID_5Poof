/*
 * KPP (Kernel Patch Protection / PatchGuard) Scrubber
 *
 * Carbon-style multi-phase PatchGuard context scanner and neutralizer.
 * Runs a background thread that locates PG timer/DPC structures in
 * kernel memory and cancels them before they fire their integrity check.
 *
 * PatchGuard fires DPC timer callbacks that verify kernel integrity.
 * We scan ntoskrnl .data/.rdata for PG context structures, validate
 * them via multiple signature phases (P1-P10), then cancel their timers.
 *
 * This must run BEFORE any inline hooks or kernel memory patches.
 */

#pragma once
#include <ntddk.h>

/* Initialize the KPP scrubber. Must be called before any kernel patching. */
NTSTATUS KppScrubInit(void);

/* Stop the scrubber thread and clean up. Call from DriverUnload. */
void KppScrubShutdown(void);

/* Returns TRUE if PatchGuard has been successfully neutralized. */
BOOLEAN KppIsNeutralized(void);
