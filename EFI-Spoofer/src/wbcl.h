#ifndef WBCL_H
#define WBCL_H

#include "general.h"

/*
 * WBCL (Windows Boot Configuration Log) hijack.
 *
 * Captures the clean TPM event log, then replaces all three sources
 * that Windows/Vanguard reads the log from:
 *   1. TCG2 Protocol GetEventLog (already hooked in tpm.c)
 *   2. ACPI TPM2 table LAML/LASA fields
 *   3. EFI Configuration Table TCG2 event log entries
 *
 * Must be called AFTER SpoofTpm() captures the clean log.
 */

/* Capture the clean event log to our own allocated buffer */
EFI_STATUS WbclCaptureFirmwareLog(void);

/* Hijack ACPI TPM2 table: LAML/LASA → our clean log */
EFI_STATUS WbclHijackAcpiTpm2(void);

/* Hijack EFI Configuration Table TCG2 entries → our clean log */
EFI_STATUS WbclHijackConfigTable(void);

/* Call all three in sequence */
void WbclInstallAll(void);

#endif
