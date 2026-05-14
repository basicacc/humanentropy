CC      = gcc
CFLAGS  = -O2 -Wall -Wextra
LDFLAGS = -lpcap -lm
TARGET  = collector
SRCS    = collector.c features.c

collector: $(SRCS) features.h
	$(CC) $(CFLAGS) -o $(TARGET) $(SRCS) $(LDFLAGS)

clean:
	rm -f $(TARGET)
