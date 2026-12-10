CXX ?= g++
CXXFLAGS ?= -std=c++17 -O2 -Wall -Wextra -Wpedantic
CPPFLAGS += -D_FILE_OFFSET_BITS=64
LDLIBS += -lzstd -lcrypto -pthread

ifeq ($(OS),Windows_NT)
  LDLIBS += -lpdh
else
  LDLIBS += -ldl
endif

SRC := src/main.cpp
TARGET := res

all: $(TARGET)
$(TARGET): $(SRC)
	$(CXX) $(CPPFLAGS) $(CXXFLAGS) -o $@ $^ $(LDLIBS)
clean:
	rm -f $(TARGET) $(TARGET).exe
.PHONY: all clean

test: $(TARGET)
	./tests/smoke.sh ./$(TARGET)
.PHONY: test
