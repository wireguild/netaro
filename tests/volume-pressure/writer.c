// Fixed-work competitor for tests/docker-latency.sh. Each worker scatters
// 16 or 80 MiB of 4 KiB writes across a sparse file, then waits for durability.
// All files are anonymous after creation and live on a disposable volume.
#define _GNU_SOURCE
#include <fcntl.h>
#include <pthread.h>
#include <stdio.h>
#include <stdlib.h>
#include <time.h>
#include <unistd.h>

#ifndef WRITE_MIB
#define WRITE_MIB 1280
#endif
enum { workers = 16, blocks = WRITE_MIB * 256 / workers, stride = 65536 };
static pthread_barrier_t ready;

static void *write_file(void *unused) {
    (void)unused;
    char path[] = "/data/blockXXXXXX";
    int fd = mkstemp(path);
    if (fd < 0 || unlink(path) != 0) {
        perror("temporary file");
        exit(1);
    }

    char page[4096] = {42};
    pthread_barrier_wait(&ready);
    // 1877 is coprime to blocks. Visit each location exactly once.
    for (int i = 0; i < blocks; i++) {
        off_t offset = (off_t)(i * 1877 % blocks) * stride;
        if (pwrite(fd, page, sizeof page, offset) != sizeof page) {
            perror("pwrite");
            exit(1);
        }
    }
    if (fdatasync(fd) != 0 || close(fd) != 0) {
        perror("sync/close");
        exit(1);
    }
    return NULL;
}

int main(void) {
    pthread_t threads[workers];
    struct timespec start, end;
    if (pthread_barrier_init(&ready, NULL, workers) != 0)
        return 1;
    clock_gettime(CLOCK_MONOTONIC, &start);
    for (int i = 0; i < workers; i++)
        if (pthread_create(&threads[i], NULL, write_file, NULL) != 0)
            return 1;
    for (int i = 0; i < workers; i++)
        if (pthread_join(threads[i], NULL) != 0)
            return 1;
    clock_gettime(CLOCK_MONOTONIC, &end);
    printf("%d MiB synced in %.3f s\n", WRITE_MIB,
           end.tv_sec - start.tv_sec + (end.tv_nsec - start.tv_nsec) / 1e9);
    return 0;
}
