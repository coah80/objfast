#ifndef SEED_H
#define SEED_H
typedef unsigned char uint8_t;
typedef signed char int8_t;
typedef unsigned short uint16_t;
typedef short int16_t;
typedef unsigned int uint32_t;
typedef int int32_t;
typedef unsigned __int64 uint64_t;
typedef __int64 int64_t;
typedef uint16_t uint16_u;
typedef uint32_t uint32_u;
typedef uint64_t uint64_u;
typedef int16_t int16_u;
typedef int32_t int32_u;
typedef int64_t int64_u;
typedef float float_u;
typedef double double_u;
typedef void *ptr_u;
#ifndef __cplusplus
typedef unsigned char bool;
#define true 1
#define false 0
#define NULL ((void *)0)
#else
#define NULL 0
#endif
#define __attribute__(x)
#define _Static_assert(c, m)
typedef uint32_t (*fn_t)();
#define INT32_MIN (-2147483647 - 1)
#define INT64_MIN (-9223372036854775807i64 - 1)

#pragma warning(disable : 4013 4024 4028 4047 4133 4142 4700 4716)

unsigned int _rotl(unsigned int, int);
unsigned int _rotr(unsigned int, int);
unsigned __int64 _rotl64(unsigned __int64, int);
unsigned __int64 _rotr64(unsigned __int64, int);
unsigned int _CountLeadingZeros(unsigned int);
unsigned int _CountLeadingZeros64(unsigned __int64);
unsigned long _byteswap_ulong(unsigned long);
unsigned short _byteswap_ushort(unsigned short);
double __fsel(double, double, double);
double __fsqrt(double);
float __fsqrts(float);
double fabs(double);
void __debugbreak(void);
#pragma intrinsic(_rotl, _rotr, _rotl64, _rotr64, _CountLeadingZeros, _CountLeadingZeros64)
#pragma intrinsic(_byteswap_ulong, _byteswap_ushort, __fsel, __fsqrt, __fsqrts, fabs, __debugbreak)

static __forceinline float as_f32(uint32_t bits) { return *(float *)&bits; }
static __forceinline double as_f64(uint64_t bits) { return *(double *)&bits; }
static __forceinline uint32_t as_u32(float f) { return *(uint32_t *)&f; }
static __forceinline uint64_t as_u64(double f) { return *(uint64_t *)&f; }

#define rol32(a, n) _rotl((uint32_t)(a), (int)(n))
#define ror32(a, n) _rotr((uint32_t)(a), (int)(n))
#define rol64(a, n) _rotl64((uint64_t)(a), (int)(n))
#define ror64(a, n) _rotr64((uint64_t)(a), (int)(n))
#define clz32(a) _CountLeadingZeros((uint32_t)(a))
#define clz64(a) _CountLeadingZeros64((uint64_t)(a))
#define bswap32(a) _byteswap_ulong((uint32_t)(a))
#define bswap16(a) _byteswap_ushort((uint16_t)(a))
#define shl32(a, n) ((uint32_t)(a) << (n))
#define lshr32(a, n) ((uint32_t)(a) >> (n))
#define ashr32(a, n) ((uint32_t)((int32_t)(a) >> (n)))
#define shl64(a, n) ((uint64_t)(a) << (n))
#define lshr64(a, n) ((uint64_t)(a) >> (n))
#define ashr64(a, n) ((uint64_t)((int64_t)(a) >> (n)))
static __forceinline uint32_t umin32(uint32_t a, uint32_t b) { return a < b ? a : b; }
static __forceinline uint32_t umax32(uint32_t a, uint32_t b) { return a > b ? a : b; }
static __forceinline uint32_t smin32(uint32_t a, uint32_t b) { return (int32_t)a < (int32_t)b ? a : b; }
static __forceinline uint32_t smax32(uint32_t a, uint32_t b) { return (int32_t)a > (int32_t)b ? a : b; }
static __forceinline uint64_t umin64(uint64_t a, uint64_t b) { return a < b ? a : b; }
static __forceinline uint64_t umax64(uint64_t a, uint64_t b) { return a > b ? a : b; }
static __forceinline uint32_t mulhi_s32(uint32_t a, uint32_t b) {
    return (uint32_t)(((int64_t)(int32_t)a * (int32_t)b) >> 32);
}
static __forceinline uint32_t mulhi_u32(uint32_t a, uint32_t b) { return (uint32_t)(((uint64_t)a * b) >> 32); }

#define f64_fma(a, b, c) ((a) * (b) + (c))
#define f32_fma(a, b, c) ((a) * (b) + (c))
#define f64_abs(a) fabs(a)
#define f32_abs(a) ((float)fabs(a))
#define f64_sqrt(a) __fsqrt(a)
#define f32_sqrt(a) __fsqrts(a)
#define f64_unordered(a, b) ((a) != (a) || (b) != (b))
#define f32_unordered(a, b) ((a) != (a) || (b) != (b))
#define f64_to_i32_trunc_sat(x) ((uint32_t)(int32_t)(x))
#define f32_to_i32_trunc_sat(x) ((uint32_t)(int32_t)(x))
#define f64_to_i64_trunc_sat(x) ((uint64_t)(int64_t)(x))
#define f32_to_i64_trunc_sat(x) ((uint64_t)(int64_t)(x))

#define __noarg 0
#define __clobbered_r3 0
#define __clobbered_r4 0
#define __clobbered_r5 0
#define __clobbered_r6 0
#define __clobbered_r7 0
#define __clobbered_r8 0
#define __clobbered_r9 0
#define __clobbered_r10 0
#define __clobbered_r11 0
#define __clobbered_r12 0
#define __clobbered_f0 0.0
#define __clobbered_f1 0.0
#define __clobbered_f2 0.0
#define __clobbered_f3 0.0
#define __clobbered_f4 0.0
#define __clobbered_f13 0.0
typedef uint64_t __regs_t;
#define __regs(first, ...) (first)
#define __trap(kind) __debugbreak()
#define __unreachable() __assume(0)
#endif
