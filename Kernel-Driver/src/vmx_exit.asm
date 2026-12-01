; vmx_exit.asm — VM exit trampoline for x64 (MASM/ml64)
;
; On VM exit, CPU jumps to HOST_RIP with guest GPRs in registers.
; We must save them before calling C code, then restore and VMRESUME.

; VMCS field encodings used here
VMCS_GUEST_RSP EQU 681Ch
VMCS_GUEST_RIP EQU 681Eh

.code

EXTERN VmxExitHandlerC:PROC

;----------------------------------------------------------------------
; AsmVmxExitHandler — VM exit entry point (set as HOST_RIP in VMCS)
;
; Saves all 16 GPRs into a stack-based VMX_GUEST_REGS struct,
; calls VmxExitHandlerC(regs), restores GPRs, then VMRESUME.
;----------------------------------------------------------------------
AsmVmxExitHandler PROC
    ; Save guest GPRs onto host stack
    push r15
    push r14
    push r13
    push r12
    push r11
    push r10
    push r9
    push r8
    push rdi
    push rsi
    push rbp
    push 0          ; RSP placeholder
    push rbx
    push rdx
    push rcx
    push rax

    ; First param (RCX) = pointer to saved regs struct
    mov rcx, rsp
    sub rsp, 28h    ; shadow space (Windows x64 ABI)

    call VmxExitHandlerC

    add rsp, 28h

    ; Restore guest GPRs
    pop rax
    pop rcx
    pop rdx
    pop rbx
    add rsp, 8      ; skip RSP placeholder
    pop rbp
    pop rsi
    pop rdi
    pop r8
    pop r9
    pop r10
    pop r11
    pop r12
    pop r13
    pop r14
    pop r15

    vmresume

    ; VMRESUME failed
    int 3
    ret
AsmVmxExitHandler ENDP

;----------------------------------------------------------------------
; AsmVmxLaunch — "Subvert the host"
;
; Sets GUEST_RSP and GUEST_RIP to point to _launched label, then
; executes VMLAUNCH. On success, CPU enters guest mode and continues
; at _launched (returning 0 to C caller). On failure, returns 1.
;----------------------------------------------------------------------
AsmVmxLaunch PROC
    ; Save RBX (callee-saved) — we use it for VMWRITE
    push rbx

    ; Set GUEST_RSP = current RSP (after our push)
    mov rbx, rsp
    mov ecx, VMCS_GUEST_RSP
    mov rdx, rbx
    vmwrite rcx, rdx

    ; Set GUEST_RIP = address of _launched label
    lea rbx, [_launched]
    mov ecx, VMCS_GUEST_RIP
    mov rdx, rbx
    vmwrite rcx, rdx

    vmlaunch

    ; VMLAUNCH failed — CF or ZF set
    pop rbx
    mov eax, 1
    ret

_launched:
    ; We arrive here in GUEST MODE after successful VMLAUNCH
    ; (CPU transparently continues in virtualized state)
    pop rbx
    xor eax, eax    ; return 0 = success
    ret
AsmVmxLaunch ENDP

END
