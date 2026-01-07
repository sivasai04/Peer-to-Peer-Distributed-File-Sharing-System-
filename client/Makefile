CXX = g++
CXXFLAGS = -std=c++17 -Wall -O2 -pthread -Wno-deprecated-declarations
LDFLAGS = -lssl -lcrypto

TARGET = client
SRC = client.cpp

all: $(TARGET)

$(TARGET): $(SRC)
	$(CXX) $(CXXFLAGS) -o $(TARGET) $(SRC) $(LDFLAGS)

clean:
	rm -f $(TARGET)
