; Decode-point detour stubs.
;
; The hooks replace the displaced entry prologue of each target (whole
; instructions covering at least five bytes) with a jump to these stubs. Each
; stub calls the displaced prologue through the trampoline and invokes the C
; observer with a normal, 16-byte aligned Microsoft x64 frame.
;
; The FRAME/allocstack directives emit unwind data, so an exception thrown by
; the game while the original function runs still unwinds through the stub to
; the caller correctly.

EXTERN g_azur_unpack_continue:QWORD
EXTERN g_azur_serialize_continue:QWORD
EXTERN AzurObserveDecodedReceive:PROC
EXTERN AzurObserveDecodedSend:PROC

.code

; void UnPackPacket(Translator* self, NetMsgData* message, MessageFlag flag, void* arg)
AzurUnPackPacketStub PROC FRAME
    sub     rsp, 48h
    .allocstack 48h
    .endprolog

    mov     [rsp + 20h], rcx
    mov     [rsp + 28h], rdx
    mov     [rsp + 30h], r8
    mov     [rsp + 38h], r9

    mov     rcx, [rsp + 20h]
    mov     rdx, [rsp + 28h]
    mov     r8,  [rsp + 30h]
    mov     r9,  [rsp + 38h]
    call    AzurObserveDecodedReceive

    mov     rcx, [rsp + 20h]
    mov     rdx, [rsp + 28h]
    mov     r8,  [rsp + 30h]
    mov     r9,  [rsp + 38h]
    call    qword ptr [g_azur_unpack_continue]

    add     rsp, 48h
    ret
AzurUnPackPacketStub ENDP

; int SerializeMessage(Translator* self, NetMsgData* message, bool sealedGcm, void* arg)
; Returns the final application-record length in EAX.
AzurSerializeMessageStub PROC FRAME
    sub     rsp, 48h
    .allocstack 48h
    .endprolog

    mov     [rsp + 20h], rcx
    mov     [rsp + 28h], rdx
    mov     [rsp + 30h], r8
    mov     [rsp + 38h], r9

    mov     rcx, [rsp + 20h]
    mov     rdx, [rsp + 28h]
    mov     r8,  [rsp + 30h]
    mov     r9,  [rsp + 38h]
    call    qword ptr [g_azur_serialize_continue]
    mov     [rsp + 40h], rax

    mov     rcx, [rsp + 20h]
    mov     edx, dword ptr [rsp + 40h]
    call    AzurObserveDecodedSend

    mov     rax, [rsp + 40h]
    add     rsp, 48h
    ret
AzurSerializeMessageStub ENDP

END
