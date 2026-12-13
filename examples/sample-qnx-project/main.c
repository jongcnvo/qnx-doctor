/* Synthetic sample QNX controller used only to demonstrate qnx-doctor.
 * It intentionally contains two classic mistakes for the audit demo:
 * printf() logging and a mutex with no priority inheritance. */
#include <pthread.h>
#include <slog2.h>
#include <stdio.h>
#include <sys/neutrino.h>

static pthread_mutex_t log_mutex;

int main(void)
{
    pthread_mutexattr_t attr;
    pthread_mutexattr_init(&attr);
    pthread_mutexattr_setprotocol(&attr, PTHREAD_PRIO_NONE); /* bug: inversion risk */
    pthread_mutex_init(&log_mutex, &attr);

    slog2f(0, 0, 0, "controller up");
    printf("controller up\n"); /* bug: blocking console I/O on target */
    return 0;
}
