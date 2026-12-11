#include <iostream>
#include <memory>
#include <string>

// Safe division: explicit guard & valid nonzero divisor
int safeDivideGuarded(int total, int divisor) {
    if (divisor == 0) {
        return 0;
    }
    return total / divisor;
}

int safeDivideConstant(int total) {
    int divisor = 4;
    return total / divisor;
}

// Polymorphic base class with proper virtual destructor (no warning expected)
class SafePolymorphicBase {
public:
    virtual ~SafePolymorphicBase() = default;
    virtual void run() const = 0;
};

class SafeDerived : public SafePolymorphicBase {
public:
    void run() const override {
        std::cout << "ok\n";
    }
};

// Protected non-virtual destructor intentionally forbids base-pointer deletion (C.35)
class NonDeletableBase {
public:
    virtual void ping() const {
        std::cout << "base\n";
    }

protected:
    ~NonDeletableBase() = default;
};

class NonDeletableChild : public NonDeletableBase {
public:
    void ping() const override {
        std::cout << "child\n";
    }
};

// Non-polymorphic inheritance (no virtual functions, no polymorphic delete warning)
struct PlainTag {
    int code = 1;
};

struct ExtendedTag : PlainTag {
    int extra = 2;
};

int runCleanComparison() {
    auto obj = std::make_unique<SafeDerived>();
    obj->run();
    ExtendedTag tag;
    return safeDivideGuarded(10, 0) + safeDivideConstant(20) + tag.code + tag.extra;
}
