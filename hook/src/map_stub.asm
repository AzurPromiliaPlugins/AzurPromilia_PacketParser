; Remote bootstrap for the manual mapper. The mapper copies the bytes between
; AzurMapBootstrapBegin and AzurMapBootstrapEnd into the target and starts a
; thread at the begin address with a MapContext pointer in RCX.
;
; The stub resolves every import inside the target, registers the image's
; exception table, calls the image entry point, and then calls the provider's
; AzurPromiliaHookStart export. MapContext offsets are asserted in
; manual_map.cpp; keep them in sync with the structure there.
;
; DWORD AzurMapBootstrap(MapContext* context)
;   +0   image
;   +8   entry
;   +16  fixup count (uint32)
;   +20  status (uint32)
;   +24  fixups (ImportFixup[32]: slot, library, name, ordinal)
;   +32  LoadLibraryA
;   +40  GetProcAddress
;   +48  RtlAddFunctionTable
;   +56  exception table
;   +64  exception count (uint32)
;   +72  RtlDeleteFunctionTable
;   +80  start export
;   +88  start argument (module path)

PUBLIC AzurMapBootstrapBegin
PUBLIC AzurMapBootstrapEnd

.code

AzurMapBootstrapBegin:
    push    rbx
    push    rsi
    push    rdi
    push    r12
    sub     rsp, 28h
    mov     rbx, rcx
    xor     esi, esi

import_loop:
    cmp     esi, dword ptr [rbx+16]
    jae     imports_done
    mov     eax, esi
    shl     rax, 5
    mov     rdi, qword ptr [rbx+24]
    add     rdi, rax
    mov     rcx, qword ptr [rdi+8]
    call    qword ptr [rbx+32]
    test    rax, rax
    jz      fail_load
    mov     r12, rax
    mov     rdx, qword ptr [rdi+16]
    test    rdx, rdx
    jnz     resolve_proc
    mov     edx, dword ptr [rdi+24]
resolve_proc:
    mov     rcx, r12
    call    qword ptr [rbx+40]
    test    rax, rax
    jz      fail_proc
    mov     rcx, qword ptr [rdi+0]
    mov     qword ptr [rcx], rax
    inc     esi
    jmp     import_loop

imports_done:
    mov     rax, qword ptr [rbx+48]
    test    rax, rax
    jz      call_entry
    mov     rcx, qword ptr [rbx+56]
    mov     edx, dword ptr [rbx+64]
    mov     r8, qword ptr [rbx+0]
    call    rax
    test    eax, eax
    jz      fail_table

call_entry:
    mov     rcx, qword ptr [rbx+0]
    mov     edx, 1
    xor     r8d, r8d
    call    qword ptr [rbx+8]
    test    eax, eax
    jz      fail_entry

    mov     rax, qword ptr [rbx+80]
    test    rax, rax
    jz      finish
    mov     rcx, qword ptr [rbx+88]
    call    rax
    test    eax, eax
    jnz     fail_start

finish:
    mov     dword ptr [rbx+20], 0
    jmp     done

fail_start:
    mov     dword ptr [rbx+20], eax
    jmp     done

fail_load:
    mov     dword ptr [rbx+68], esi
    mov     dword ptr [rbx+20], 126
    jmp     done

fail_proc:
    mov     dword ptr [rbx+68], esi
    mov     dword ptr [rbx+20], 127
    jmp     done

fail_table:
    mov     dword ptr [rbx+20], 193
    jmp     done

fail_entry:
    mov     dword ptr [rbx+20], 1114
    mov     rax, qword ptr [rbx+72]
    test    rax, rax
    jz      done
    mov     rcx, qword ptr [rbx+56]
    call    rax

done:
    mov     eax, dword ptr [rbx+20]
    add     rsp, 28h
    pop     r12
    pop     rdi
    pop     rsi
    pop     rbx
    ret

AzurMapBootstrapEnd:

END
