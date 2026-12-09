/* Minimal macOS Darwin header for cross-compiling cpu_bench.c on Linux with clang + ld64.lld */
#pragma once
#include <stdint.h>
#include <stddef.h>

typedef int pid_t;
typedef long ssize_t;
typedef long time_t;
typedef int64_t off_t;

struct timespec {
	time_t tv_sec;
	long tv_nsec;
};

#define CLOCK_MONOTONIC     6
#define CLOCK_MONOTONIC_RAW 4

#define PROT_READ   0x01
#define PROT_WRITE  0x02
#define MAP_PRIVATE 0x0002
#define MAP_ANON    0x1000
#define MAP_FAILED  ((void *)-1)

extern void *__stdoutp;
#define stdout __stdoutp

typedef void *pthread_t;
typedef void pthread_attr_t;

void *malloc(size_t);
void *calloc(size_t, size_t);
void free(void *);
void *memset(void *, int, size_t);
void *memcpy(void *, const void *, size_t);
void *memmove(void *, const void *, size_t);
int memcmp(const void *, const void *, size_t);
size_t strlen(const char *);
int printf(const char *, ...);
int fflush(void *);
void qsort(void *, size_t, size_t, int (*)(const void *, const void *));
pid_t getpid(void);
pid_t getppid(void);
int clock_gettime(int, struct timespec *);
void *mmap(void *, size_t, int, int, int, off_t);
int munmap(void *, size_t);
int pthread_create(pthread_t *, const pthread_attr_t *, void *(*)(void *), void *);
int pthread_join(pthread_t, void **);
