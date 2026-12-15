; Minimal target and detour used by AzurPromiliaHookTests to verify the inline
; hook engine and a decode-point trampoline stub without loading the game.

EXTERN g_test_continue:QWORD
EXTERN g_test_calls:QWORD
EXTERN g_test_last_self:QWORD
EXTERN g_test_last_second:QWORD
EXTERN TestObserver:PROC

.code

; First instruction is exactly five bytes, like the mainland/Taiwan/Japan
; Translator.UnPackPacket entry.
TestTarget PROC
    mov     qword ptr [rsp + 8], rbx
    mov     eax, ecx
    add     eax, edx
    ret
TestTarget ENDP

; Prologue of three instructions (six bytes), like the Korean
; Translator.SerializeMessage entry: push r15; push r14; push r13.
TestPushTarget PROC
    push    r15
    push    r14
    push    r13
    push    r12
    mov     eax, ecx
    add     eax, edx
    pop     r12
    pop     r13
    pop     r14
    pop     r15
    ret
TestPushTarget ENDP

; The same framing pattern as AzurUnPackPacketStub.
TestStub PROC FRAME
    sub     rsp, 48h
    .allocstack 48h
    .endprolog

    mov     [rsp + 20h], rcx
    mov     [rsp + 28h], rdx

    mov     rcx, [rsp + 20h]
    mov     rdx, [rsp + 28h]
    call    TestObserver

    mov     rcx, [rsp + 20h]
    mov     rdx, [rsp + 28h]
    call    qword ptr [g_test_continue]

    add     rsp, 48h
    ret
TestStub ENDP

END
