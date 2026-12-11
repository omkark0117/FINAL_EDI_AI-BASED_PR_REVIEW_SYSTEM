#include <cstdlib>
#include <cstring>
#include <iostream>
#include <string>
#include <vector>

// 1. Unsafe strcpy into a fixed-size buffer (CWE-120)
void copyUserInput(const char* input) {
    char buffer[16];
    strcpy(buffer, input);
    std::cout << buffer << "\n";
}

// 2a. Uncertain division: count comes from an external caller with no zero path visible here
int computeUncertainAverage(int total, int count) {
    return total / count;
}

// 2b. Provable division by zero via constant variable and via identifiable call site
int divideByTrackedZero(int total) {
    int zeroDivisor = 0;
    return total / zeroDivisor;
}

int divideAtCallSite(int total, int divisor) {
    return total / divisor;
}

int triggerZeroCallSite() {
    return divideAtCallSite(100, 0);
}

// 3. Array index out of bounds (CWE-788)
int readOutOfBounds() {
    int scores[4] = {10, 20, 30, 40};
    return scores[5];
}

// 4. Memory leak: dynamic array never freed with delete[] (CWE-401)
void leakBuffer() {
    int* data = new int[32];
    data[0] = 7;
    std::cout << data[0] << "\n";
}

// 5. Command injection through system() (CWE-78)
void runSystemCommand(const char* userArg) {
    system(userArg);
}

// 6. Polymorphic base class missing virtual destructor + derived class + base-pointer deletion
class PolymorphicBase {
public:
    virtual void execute() {
        std::cout << "base\n";
    }
    ~PolymorphicBase() {}
};

class DerivedWorker : public PolymorphicBase {
public:
    DerivedWorker() : items_(new int[8]) {}
    ~DerivedWorker() {
        delete[] items_;
    }
    void execute() override {
        std::cout << "derived\n";
    }

private:
    int* items_;
};

void destroyPolymorphic(PolymorphicBase* ptr) {
    delete ptr;
}

// 7. Code quality / performance advisory case (should NOT be labeled "Confirmed Security Risk")
void logLargeMessage(std::string payload) {
    std::cout << payload << "\n";
}
