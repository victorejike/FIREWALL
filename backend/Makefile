CXX      := g++
CXXFLAGS := -std=c++17 -O2 -Wall -Wextra -Werror -Iinclude
BIN_DIR  := bin
OBJ_DIR  := obj

CORE_SRCS := src/packet_parser.cpp \
             src/flow_tracker.cpp \
             src/rule_cache.cpp \
             src/pcap_reader.cpp \
             src/live_capture.cpp \
             src/synthetic_feed.cpp \
             src/metrics_exporter.cpp

CORE_OBJS := $(patsubst src/%.cpp,$(OBJ_DIR)/%.o,$(CORE_SRCS))
TARGET    := $(BIN_DIR)/firewall_capture

.PHONY: all clean dirs test

all: dirs $(TARGET)

dirs:
	@mkdir -p $(BIN_DIR) $(OBJ_DIR)

$(OBJ_DIR)/%.o: src/%.cpp
	$(CXX) $(CXXFLAGS) -c $< -o $@

$(TARGET): $(OBJ_DIR)/main.o $(CORE_OBJS)
	$(CXX) $(CXXFLAGS) $^ -o $@

test: dirs $(CORE_OBJS)
	$(CXX) $(CXXFLAGS) tests/test_packet_parser.cpp $(CORE_OBJS) -o $(BIN_DIR)/test_packet_parser
	$(CXX) $(CXXFLAGS) tests/test_pcap_reader.cpp $(CORE_OBJS) -o $(BIN_DIR)/test_pcap_reader
	./$(BIN_DIR)/test_packet_parser
	./$(BIN_DIR)/test_pcap_reader

clean:
	rm -rf $(OBJ_DIR) $(BIN_DIR)
