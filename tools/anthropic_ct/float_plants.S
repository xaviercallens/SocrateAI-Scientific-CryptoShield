/* Functions named bad_ compute in floating point; those named ok_ do not. */
#define F(name, ...) .globl name; .type name, %function; name: __VA_ARGS__; ret; .size name, . - name
	.text
#ifdef __x86_64__
F(bad_vector, vmulpd %ymm0, %ymm0, %ymm0)
F(bad_fused, vfmadd231pd %zmm0, %zmm0, %zmm0)
F(bad_half, vaddph %zmm0, %zmm0, %zmm0)
F(bad_x87, fmul %st(1), %st)
F(bad_load, fldl (%rdi))
F(bad_convert, cvtsi2sd %rax, %xmm0)
F(bad_compare, ucomisd %xmm1, %xmm0)
F(bad_mask, vcmpltps %ymm1, %ymm0, %ymm0)
F(bad_library, call exp@PLT)
F(bad_table, call *log2@GOTPCREL(%rip))
F(bad_software, call __multf3@PLT)
	.data; .quad sin; .text /* under bad_imported */
F(bad_many, call _ZGVbN2v_sin@PLT)
F(bad_unknown, .byte 0x62, 0xf5, 0x75, 0x48, 0x58, 0xc2)
F(bad_after_return, ret; vsqrtpd %ymm0, %ymm0)
F(ok_integer, vpmadd52luq %zmm0, %zmm0, %zmm0; vpmulld %ymm0, %ymm0, %ymm0; vpdpwssd %zmm0, %zmm0, %zmm0; repz cmpsl; vcompressps %zmm0, %zmm1)
F(ok_move, movaps %xmm1, %xmm0; vshufps $1, %ymm0, %ymm0, %ymm0; vxorps %xmm0, %xmm0, %xmm0; vblendvpd %ymm0, %ymm0, %ymm0, %ymm0)
F(ok_clear, fldz; fstp %st(0); fninit)
F(ok_named_AArch64, nop) /* the architecture is read from the header, not from names */
#define BAD 0xc5, 0xfd, 0x59, 0xc0 /* vmulpd */
#define JUMP jne
#else
	.arch armv8.6-a+sve
F(bad_scalar, fmul d0, d0, d0)
F(bad_vector, fmla v0.2d, v0.2d, v0.2d)
F(bad_sve, fadd z0.d, z0.d, z0.d)
F(bad_brain, bfdot v0.4s, v0.8h, v0.8h)
F(bad_convert, ucvtf d0, x0)
F(bad_compare, fcmp d0, d1)
F(bad_library, bl exp)
F(bad_tail, b log2)
F(ok_imported, adrp x0, :got:sin; ldr x0, [x0, :got_lo12:sin]; blr x0) /* under bad_imported */
F(bad_software, bl __multf3)
F(bad_complex, bl cexp)
F(bad_unknown, .inst 0x6ea0dc00)
F(bad_after_return, ret; fsqrt d0, d0)
F(ok_integer, sqrdmulh v0.4s, v0.4s, v0.4s; bfi x0, x1, 1, 2; bfxil x0, x1, 1, 2; udot v0.4s, v0.16b, v0.16b)
F(ok_move, fmov d0, x0; fmov x0, v0.d[1]; fcsel d0, d0, d1, eq; fneg d0, d0)
#define BAD 0x00, 0x08, 0x60, 0x1e /* fmul */
#define JUMP b.ne
#endif
/* An image of bytes: a table that reads like floating point, code that only a branch reaches, code without a type,
 * and code below an entry.  --data names all but the third. */
ok_data: .byte BAD
bad_reached: .byte BAD
	ret
bad_untyped: .byte BAD
	ret
	.globl ok_entry
	.type ok_entry, %function
ok_entry: JUMP bad_reached
bad_below: .byte BAD
	ret
	.section .note.GNU-stack, "", %progbits
