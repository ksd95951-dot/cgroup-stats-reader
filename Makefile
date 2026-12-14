CC = gcc
CFLAGS = -Wall -Wextra -Werror -O2 -std=c11
TARGET = cgroup_reader
UNIT_TARGET = unit_tests
SRC = src/main.c src/cgroup_reader.c src/formatter.c
LIB_SRC = src/cgroup_reader.c src/formatter.c

all: $(TARGET)

$(TARGET): $(SRC) src/cgroup_reader.h
	$(CC) $(CFLAGS) -o $(TARGET) $(SRC)

$(UNIT_TARGET): tests/unit_tests.c $(LIB_SRC) src/cgroup_reader.h
	$(CC) $(CFLAGS) -Isrc -o $(UNIT_TARGET) tests/unit_tests.c $(LIB_SRC)

test: $(TARGET) $(UNIT_TARGET)
	./$(UNIT_TARGET)
	chmod +x tests/test_runner.sh
	./tests/test_runner.sh

clean:
	rm -f $(TARGET) $(UNIT_TARGET)
