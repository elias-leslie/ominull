#ifndef OMINULL_WINDOWS_PATH_H
#define OMINULL_WINDOWS_PATH_H

#include <stdbool.h>
#include <string.h>

/* Never use a truncated path for a staged update, interpreter or credential. */
static inline bool WinPathJoin(char *out, size_t cap, const char *dir, const char *leaf) {
    size_t base = strlen(dir), name = strlen(leaf);
    if (base >= cap || name + 1 >= cap - base) return false;
    memcpy(out, dir, base);
    out[base] = '\\';
    memcpy(out + base + 1, leaf, name + 1);
    return true;
}
#endif
