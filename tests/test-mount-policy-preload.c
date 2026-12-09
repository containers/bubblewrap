/* Test-only fault injection for filesystem mount policy handling. */
#include <dlfcn.h>
#include <errno.h>
#include <string.h>
#include <stdlib.h>
#include <sys/mount.h>

typedef int (*mount_func) (const char *, const char *, const char *,
                           unsigned long, const void *);

static mount_func real_mount;

__attribute__((constructor)) static void
resolve_mount (void)
{
  void *symbol = dlsym (RTLD_NEXT, "mount");
  memcpy (&real_mount, &symbol, sizeof (real_mount));
}

int
mount (const char *source, const char *target, const char *type,
       unsigned long flags, const void *data)
{
  const char *mode = getenv ("BWRAP_POLICY_MODE");
  unsigned long required = MS_NOEXEC | MS_NOSUID | MS_NODEV;

  if (mode != NULL && target != NULL &&
      (strcmp (mode, "fs-targets") == 0 || strcmp (mode, "all-targets") == 0) &&
      strncmp (target, "/proc/self/fd/", strlen ("/proc/self/fd/")) == 0 &&
      (strcmp (mode, "all-targets") == 0 || type != NULL))
    {
      errno = ELOOP;
      return -1;
    }

  if (mode != NULL && type != NULL &&
      (flags & (MS_BIND | MS_MOVE | MS_REMOUNT)) == 0)
    {
      if (strcmp (type, "devpts") == 0)
        required &= ~MS_NODEV;

      if ((flags & required) != required)
        {
          errno = EPERM;
          return -1;
        }
    }

  if (real_mount == NULL)
    {
      errno = ENOSYS;
      return -1;
    }
  return real_mount (source, target, type, flags, data);
}
