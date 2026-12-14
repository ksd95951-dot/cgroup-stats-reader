CC = gcc
CFLAGS = -Wall -Wextra -Werror -O2 -std=c11
TARGET = cgroup_reader
SRC = src/main.c src/cgroup_reader.c src/formatter.c

all: $(TARGET)

$(TARGET): $(SRC)
	$(CC) $(CFLAGS) -o $(TARGET) $(SRC)

test: $(TARGET)
	chmod +x tests/test_runner.sh
	./tests/test_runner.sh

clean:
	rm -f $(TARGET)
