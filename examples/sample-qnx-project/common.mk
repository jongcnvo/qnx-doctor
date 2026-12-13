# Sample QNX project build file (synthetic example for qnx-doctor demos).
ifndef QNX_TARGET
$(error QNX_TARGET is not set - source qnxsdp-env.sh first)
endif

CPU = aarch64le
CC = qcc -Vgcc_ntoaarch64le
CFLAGS = -O2 -Wall -Wextra

all: controller
controller: main.c
	$(CC) $(CFLAGS) -o controller main.c -lslog2
