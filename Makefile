CXX      := g++
CXXFLAGS := -std=c++17 -Wall -Wextra -Iinclude -Isrc
LDFLAGS  := -lpcap

TARGET  := cap
SOURCES := capture.cpp src/flow-tracker.cpp src/detector.cpp src/alert.cpp
OBJECTS := $(SOURCES:.cpp=.o)

$(TARGET): $(OBJECTS)
	$(CXX) $(OBJECTS) -o $(TARGET) $(LDFLAGS)

%.o: %.cpp
	$(CXX) $(CXXFLAGS) -c $< -o $@

clean:
	rm -f $(TARGET) $(OBJECTS)

.PHONY: clean