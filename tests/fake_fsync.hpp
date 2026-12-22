#ifndef NILKEY_TEST_FAKE_FSYNC_HPP
#define NILKEY_TEST_FAKE_FSYNC_HPP

// Replaces fsync() in the test program that includes this header (one source
// file only): the definition in the executable is found before the one in libc.
// It records which directories were synced and can make a directory sync fail,
// neither of which a test can observe or cause with the real call.

#include <sys/stat.h>
#include <sys/syscall.h>
#include <unistd.h>

#include <algorithm>
#include <cerrno>
#include <string>
#include <vector>

namespace nilkey::test {

inline bool fail_directory_fsync = false;
inline std::vector<ino_t> synced_directories;

// Forgets earlier calls, and lets directory syncs work again when a test ends,
// even on an early return.
class ScopedFsync {
 public:
  explicit ScopedFsync(bool fail_directories) {
    fail_directory_fsync = fail_directories;
    synced_directories.clear();
  }
  ScopedFsync(const ScopedFsync&) = delete;
  ScopedFsync& operator=(const ScopedFsync&) = delete;
  ~ScopedFsync() { fail_directory_fsync = false; }
};

inline bool WasSynced(const std::string& dir) {
  struct stat st;
  if (stat(dir.c_str(), &st) != 0) return false;
  return std::find(synced_directories.begin(), synced_directories.end(), st.st_ino) !=
         synced_directories.end();
}

}  // namespace nilkey::test

extern "C" int fsync(int fd) {
  struct stat st;
  if (fstat(fd, &st) != 0) return -1;
  if (S_ISDIR(st.st_mode)) {
    if (nilkey::test::fail_directory_fsync) {
      errno = EIO;
      return -1;
    }
    nilkey::test::synced_directories.push_back(st.st_ino);
  }
  return static_cast<int>(syscall(SYS_fsync, fd));
}

#endif  // NILKEY_TEST_FAKE_FSYNC_HPP
