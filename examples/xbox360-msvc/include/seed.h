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
typedef unsigned char bool;
#define true 1
#define false 0
#define NULL ((void *)0)
#define __attribute__(x)
#define _Static_assert(c, m)
typedef uint32_t (*fn_t)();
#define INT32_MIN (-2147483647 - 1)
#define INT64_MIN (-9223372036854775807i64 - 1)
#endif
