// Leak detection is off for every fuzz and -standalone binary, at build time (docs/rules/c.md).
extern "C" int __lsan_is_turned_off() { return 1; }
