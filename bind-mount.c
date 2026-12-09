/* bubblewrap
 * Copyright (C) 2016 Alexander Larsson
 * SPDX-License-Identifier: LGPL-2.0-or-later
 *
 * This program is free software; you can redistribute it and/or
 * modify it under the terms of the GNU Lesser General Public
 * License as published by the Free Software Foundation; either
 * version 2 of the License, or (at your option) any later version.
 *
 * This library is distributed in the hope that it will be useful,
 * but WITHOUT ANY WARRANTY; without even the implied warranty of
 * MERCHANTABILITY or FITNESS FOR A PARTICULAR PURPOSE. See the GNU
 * Lesser General Public License for more details.
 *
 * You should have received a copy of the GNU Lesser General Public
 * License along with this library. If not, see <http://www.gnu.org/licenses/>.
 *
 */

#include "config.h"

#include <sys/mount.h>

#include "utils.h"
#include "bind-mount.h"

#if ASSUMED_KERNEL < BWRAP_KERNEL_VERSION (5, 12, 0)
#  define USE_MOUNT_SETATTR_FALLBACK 1
#else
#  define USE_MOUNT_SETATTR_FALLBACK 0
#endif

static bind_mount_result mount_setattr_setup (const char *resolved_dest,
                                              bind_option_t options,
                                              char **failing_path);

static bind_mount_result mount_setattr_fallback (const char *resolved_dest,
                                                 bind_option_t options,
                                                 char **failing_path);

bool opt_force_mount_setattr_fallback = false;

static int
mount_with_policy_flags_internal (const char *source,
                                  const char *target,
                                  const char *type,
                                  unsigned long *attempt_flags,
                                  const void *data,
                                  const char *target_display UNUSED,
                                  unsigned long restrictive_flags)
{
  unsigned long missing_flags;
  int ret;

  ret = mount (source, target, type, *attempt_flags, data);
  if (ret == 0)
    return 0;

  int saved_errno = errno;
  missing_flags = restrictive_flags & ~*attempt_flags;
  if (saved_errno != EPERM || missing_flags == 0)
    {
      errno = saved_errno;
      return -1;
    }

  *attempt_flags |= missing_flags;
  debug ("Mount on %s was denied; retrying with missing policy-required flags %#lx",
        target_display, missing_flags);
  return mount (source, target, type, *attempt_flags, data);
}

int
mount_with_policy_flags (const char *source,
                         const char *target,
                         const char *type,
                         unsigned long flags,
                         const void *data,
                         const char *target_display,
                         unsigned long restrictive_flags)
{
  return mount_with_policy_flags_internal (source, target, type, &flags, data,
                                           target_display, restrictive_flags);
}

#if USE_MOUNT_SETATTR_FALLBACK
static char *
skip_token (char *line, bool eat_whitespace)
{
  while (*line != ' ' && *line != '\n')
    line++;

  if (eat_whitespace && *line == ' ')
    line++;

  return line;
}

static char *
unescape_inline (char *escaped)
{
  char *unescaped, *res;
  const char *end;

  res = escaped;
  end = escaped + strlen (escaped);

  unescaped = escaped;
  while (escaped < end)
    {
      if (*escaped == '\\')
        {
          *unescaped++ =
            ((escaped[1] - '0') << 6) |
            ((escaped[2] - '0') << 3) |
            ((escaped[3] - '0') << 0);
          escaped += 4;
        }
      else
        {
          *unescaped++ = *escaped++;
        }
    }
  *unescaped = 0;
  return res;
}

static bool
match_token (const char *token, const char *token_end, const char *str)
{
  while (token != token_end && *token == *str)
    {
      token++;
      str++;
    }
  if (token == token_end)
    return *str == 0;

  return false;
}

static unsigned long
decode_mountoptions (const char *options)
{
  const char *token, *end_token;
  int i;
  unsigned long flags = 0;
  static const struct  { int   flag;
                         const char *name;
  } flags_data[] = {
    { 0, "rw" },
    { MS_RDONLY, "ro" },
    { MS_NOSUID, "nosuid" },
    { MS_NODEV, "nodev" },
    { MS_NOEXEC, "noexec" },
    { MS_NOATIME, "noatime" },
    { MS_NODIRATIME, "nodiratime" },
    { MS_RELATIME, "relatime" },
    { 0, NULL }
  };

  token = options;
  do
    {
      end_token = strchr (token, ',');
      if (end_token == NULL)
        end_token = token + strlen (token);

      for (i = 0; flags_data[i].name != NULL; i++)
        {
          if (match_token (token, end_token, flags_data[i].name))
            {
              flags |= flags_data[i].flag;
              break;
            }
        }

      if (*end_token != 0)
        token = end_token + 1;
      else
        token = NULL;
    }
  while (token != NULL);

  return flags;
}

typedef struct MountInfo MountInfo;
struct MountInfo {
  char *mountpoint;
  unsigned long options;
};

typedef MountInfo *MountTab;

static void
mount_tab_free (MountTab tab)
{
  int i;

  for (i = 0; tab[i].mountpoint != NULL; i++)
    free (tab[i].mountpoint);
  free (tab);
}

static inline void
cleanup_mount_tabp (void *p)
{
  void **pp = (void **) p;

  if (*pp)
    mount_tab_free ((MountTab)*pp);
}

#define cleanup_mount_tab __attribute__((cleanup (cleanup_mount_tabp)))

typedef struct MountInfoLine MountInfoLine;
struct MountInfoLine {
  const char *mountpoint;
  const char *options;
  bool covered;
  int id;
  int parent_id;
  MountInfoLine *first_child;
  MountInfoLine *next_sibling;
};

static unsigned int
count_lines (const char *data)
{
  unsigned int count = 0;
  const char *p = data;

  while (*p != 0)
    {
      if (*p == '\n')
        count++;
      p++;
    }

  /* If missing final newline, add one */
  if (p > data && *(p-1) != '\n')
    count++;

  return count;
}

static int
count_mounts (MountInfoLine *line)
{
  MountInfoLine *child;
  int res = 0;

  if (!line->covered)
    res += 1;

  child = line->first_child;
  while (child != NULL)
    {
      res += count_mounts (child);
      child = child->next_sibling;
    }

  return res;
}

static MountInfo *
collect_mounts (MountInfo *info, MountInfoLine *line)
{
  MountInfoLine *child;

  if (!line->covered)
    {
      info->mountpoint = xstrdup (line->mountpoint);
      info->options = decode_mountoptions (line->options);
      info ++;
    }

  child = line->first_child;
  while (child != NULL)
    {
      info = collect_mounts (info, child);
      child = child->next_sibling;
    }

  return info;
}

static MountTab
parse_mountinfo (const char *root_mount)
{
  cleanup_free char *mountinfo = NULL;
  cleanup_free MountInfoLine *lines = NULL;
  cleanup_free MountInfoLine **by_id = NULL;
  cleanup_mount_tab MountTab mount_tab = NULL;
  MountInfo *end_tab;
  int n_mounts;
  char *line;
  unsigned int i;
  int max_id;
  unsigned int n_lines;
  int root;

  mountinfo = load_file_at (proc_fd, "self/mountinfo");
  if (mountinfo == NULL)
    die_with_error ("Can't open /proc/self/mountinfo");

  n_lines = count_lines (mountinfo);
  lines = xcalloc (n_lines, sizeof (MountInfoLine));

  max_id = 0;
  line = mountinfo;
  i = 0;
  root = -1;
  while (*line != 0)
    {
      int rc, consumed = 0;
      unsigned int maj, min;
      char *end;
      char *rest;
      char *mountpoint;
      char *mountpoint_end;
      char *options;
      char *options_end;
      char *next_line;

      assert (i < n_lines);

      end = strchr (line, '\n');
      if (end != NULL)
        {
          *end = 0;
          next_line = end + 1;
        }
      else
        next_line = line + strlen (line);

      rc = sscanf (line, "%d %d %u:%u %n", &lines[i].id, &lines[i].parent_id, &maj, &min, &consumed);
      if (rc != 4)
        die ("Can't parse mountinfo line");
      rest = line + consumed;

      rest = skip_token (rest, true); /* mountroot */
      mountpoint = rest;
      rest = skip_token (rest, false); /* mountpoint */
      mountpoint_end = rest++;
      options = rest;
      rest = skip_token (rest, false); /* vfs options */
      options_end = rest;

      *mountpoint_end = 0;
      lines[i].mountpoint = unescape_inline (mountpoint);

      *options_end = 0;
      lines[i].options = options;

      if (lines[i].id > max_id)
        max_id = lines[i].id;
      if (lines[i].parent_id > max_id)
        max_id = lines[i].parent_id;

      if (path_equal (lines[i].mountpoint, root_mount))
        root = i;

      i++;
      line = next_line;
    }
  assert (i == n_lines);

  if (root == -1)
    {
      mount_tab = xcalloc (1, sizeof (MountInfo));
      return steal_pointer (&mount_tab);
    }

  by_id = xcalloc (max_id + 1, sizeof (MountInfoLine*));
  for (i = 0; i < n_lines; i++)
    by_id[lines[i].id] = &lines[i];

  for (i = 0; i < n_lines; i++)
    {
      MountInfoLine *this = &lines[i];
      MountInfoLine *parent = by_id[this->parent_id];
      MountInfoLine **to_sibling;
      MountInfoLine *sibling;
      bool covered = false;

      if (!has_path_prefix (this->mountpoint, root_mount))
        continue;

      if (parent == NULL)
        continue;

      if (strcmp (parent->mountpoint, this->mountpoint) == 0)
        parent->covered = true;

      to_sibling = &parent->first_child;
      sibling = parent->first_child;
      while (sibling != NULL)
        {
          /* If this mountpoint is a path prefix of the sibling,
           * say this->mp=/foo/bar and sibling->mp=/foo, then it is
           * covered by the sibling, and we drop it. */
          if (has_path_prefix (this->mountpoint, sibling->mountpoint))
            {
              covered = true;
              break;
            }

          /* If the sibling is a path prefix of this mount point,
           * say this->mp=/foo and sibling->mp=/foo/bar, then the sibling
           * is covered, and we drop it.
            */
          if (has_path_prefix (sibling->mountpoint, this->mountpoint))
            *to_sibling = sibling->next_sibling;
          else
            to_sibling = &sibling->next_sibling;
          sibling = sibling->next_sibling;
        }

      if (covered)
          continue;

      *to_sibling = this;
    }

  n_mounts = count_mounts (&lines[root]);
  mount_tab = xcalloc (n_mounts + 1, sizeof (MountInfo));

  end_tab = collect_mounts (&mount_tab[0], &lines[root]);
  assert (end_tab == &mount_tab[n_mounts]);

  return steal_pointer (&mount_tab);
}
#endif /* USE_MOUNT_SETATTR_FALLBACK */

/* Resolve TARGET_PATH beneath TARGET_ROOT and return a pinned fd only if
 * it still identifies the destination Bubblewrap prepared. safe_openat()
 * confines path resolution to TARGET_ROOT. */
static int
open_verified_target (const char *target_root,
                      const char *target_path,
                      int target_fd,
                      bool require_directory,
                      struct stat *target_st)
{
  int root_fd = -1;
  int checked_fd = -1;
  struct stat expected_st, checked_st;
  int saved_errno;

  root_fd = TEMP_FAILURE_RETRY (open (target_root, O_PATH | O_DIRECTORY | O_CLOEXEC));
  if (root_fd < 0)
    return -1;

  int flags = O_PATH | O_CLOEXEC;
  if (require_directory)
    flags |= O_DIRECTORY;
  checked_fd = safe_openat (root_fd, target_root, target_path, flags, 0);
  if (checked_fd < 0)
    goto fail;

  if (fstat (target_fd, &expected_st) != 0 || fstat (checked_fd, &checked_st) != 0)
    goto fail;
  if (expected_st.st_dev != checked_st.st_dev ||
      expected_st.st_ino != checked_st.st_ino ||
      (expected_st.st_mode & S_IFMT) != (checked_st.st_mode & S_IFMT) ||
      (require_directory && !S_ISDIR (expected_st.st_mode)))
    {
      errno = ESTALE;
      goto fail;
    }

  *target_st = expected_st;
  close (root_fd);
  return checked_fd;

fail:
  saved_errno = errno;
  if (checked_fd >= 0)
    close (checked_fd);
  close (root_fd);
  errno = saved_errno;
  return -1;
}

/* After a legacy bind mount is rejected because its target traverses
 * /proc/self/fd/N, resolve the requested target beneath its root, verify
 * that it matches the pinned destination, then attach the source mount.
 * Set attributes before attachment when possible; otherwise use the existing
 * post-attachment attribute setup. */
static int
mount_bind_on_fd_target (int source_fd,
                         int target_fd,
                         const char *target_root,
                         const char *target_path,
                         bind_option_t options,
                         bool *mount_attrs_set)
{
  cleanup_fd int checked_fd = -1;
  cleanup_fd int tree_fd = -1;
  struct stat target_st;
  unsigned int open_tree_flags = OPEN_TREE_CLONE | AT_EMPTY_PATH | OPEN_TREE_CLOEXEC;
  bool recursive = (options & BIND_RECURSIVE) != 0;

  *mount_attrs_set = false;
  checked_fd = open_verified_target (target_root, target_path,
                                     target_fd, false, &target_st);
  if (checked_fd < 0)
    return -1;

  if (recursive && S_ISDIR (target_st.st_mode))
    open_tree_flags |= AT_RECURSIVE;

  tree_fd = open_tree_wrapper (source_fd, "", open_tree_flags);
  if (tree_fd < 0)
    return -1;

  /* Prefer setting attributes while the mount is detached. If
   * mount_setattr() is unavailable, the caller applies them using the
   * existing attribute setup after attachment. */
  if (!opt_force_mount_setattr_fallback)
    {
      struct mount_attr attr = {
        .attr_clr = 0,
        .attr_set = MOUNT_ATTR_NOSUID,
      };
      unsigned int setattr_flags = AT_EMPTY_PATH;

      if (!(options & BIND_DEVICES))
        attr.attr_set |= MOUNT_ATTR_NODEV;
      if (options & BIND_READONLY)
        attr.attr_set |= MOUNT_ATTR_RDONLY;
      if (recursive && S_ISDIR (target_st.st_mode))
        setattr_flags |= AT_RECURSIVE;

      if (mount_setattr_wrapper (tree_fd, "", setattr_flags,
                                 &attr, sizeof (attr)) == 0)
        *mount_attrs_set = true;
      else if (errno != ENOSYS)
        return -1;
    }

#if !USE_MOUNT_SETATTR_FALLBACK
  if (!*mount_attrs_set)
    {
      errno = ENOSYS;
      return -1;
    }
#endif

  debug ("Attaching bind on %s with open_tree + move_mount after ELOOP",
         target_path);
  return move_mount_wrapper (tree_fd, "", target_fd, "",
                             MOVE_MOUNT_F_EMPTY_PATH | MOVE_MOUNT_T_EMPTY_PATH);
}

/* Retry a mount on a directory fd without traversing /proc/self/fd/N. */
static int
mount_at_fd_path (const char *source,
                  const char *type,
                  unsigned long *attempt_flags,
                  const void *data,
                  const char *target_root,
                  const char *target_path,
                  int target_fd,
                  unsigned long restrictive_flags)
{
  cleanup_fd int checked_fd = -1;
  cleanup_fd int cwd_fd = -1;
  struct stat target_st;
  int ret, mount_errno;

  checked_fd = open_verified_target (target_root, target_path,
                                     target_fd, true, &target_st);
  if (checked_fd < 0)
    return -1;

  cwd_fd = TEMP_FAILURE_RETRY (open (".", O_PATH | O_DIRECTORY | O_CLOEXEC));
  if (cwd_fd < 0)
    return -1;
  if (fchdir (checked_fd) != 0)
    return -1;

  ret = mount_with_policy_flags_internal (source, ".", type, attempt_flags,
                                          data, target_path, restrictive_flags);
  mount_errno = errno;
  if (fchdir (cwd_fd) != 0 && ret == 0)
    {
      ret = -1;
      mount_errno = errno;
    }
  if (ret != 0)
    errno = mount_errno;
  return ret;
}

/* Keep the original mount attempt. Retry missing policy flags only after
 * EPERM, then handle ELOOP for verified directory targets. */
int
mount_with_policy_fallback (const char *source,
                            const char *type,
                            unsigned long flags,
                            const void *data,
                            const char *target_root,
                            const char *target_path,
                            int target_fd,
                            unsigned long restrictive_flags)
{
  cleanup_free char *proc_target = fd_to_proc_path (target_fd);
  unsigned long attempt_flags = flags;
  int ret, saved_errno;

  ret = mount_with_policy_flags_internal (source, proc_target, type,
                                          &attempt_flags, data, target_path,
                                          restrictive_flags);
  if (ret == 0)
    return 0;
  saved_errno = errno;

  if (saved_errno == ELOOP && target_root != NULL && target_path != NULL)
    {
      struct stat target_st;

      if (fstat (target_fd, &target_st) == 0 && S_ISDIR (target_st.st_mode))
        {
          debug ("Retrying ELOOP mount on %s through a verified directory fd",
                 target_path);
          ret = mount_at_fd_path (source, type, &attempt_flags, data,
                                  target_root, target_path, target_fd,
                                  restrictive_flags);
          if (ret == 0)
            return 0;
          saved_errno = errno;
        }
    }

  errno = saved_errno;
  return -1;
}

bind_mount_result
bind_mount (const char   *src,
            const char   *dest,
            bind_option_t options,
            char        **failing_path)
{
  cleanup_fd int dest_fd =
    TEMP_FAILURE_RETRY (open (dest, O_PATH | O_CLOEXEC));

  if (dest_fd < 0)
    {
      if (failing_path != NULL)
        *failing_path = xstrdup (dest);
      return BIND_MOUNT_ERROR_OPEN_FD;
    }

  cleanup_fd int src_fd =
    TEMP_FAILURE_RETRY (open (src, O_PATH | O_CLOEXEC));

  if (src_fd < 0)
    {
      if (failing_path != NULL)
        *failing_path = xstrdup (src);
      return BIND_MOUNT_ERROR_OPEN_FD;
    }

  return bind_mount_fd (src_fd, dest_fd, "/", dest, options, failing_path);
}

bind_mount_result
bind_mount_fd (int           src_fd,
               int           dest_fd,
               const char   *dest_root,
               const char   *dest_path,
               bind_option_t options,
               char        **failing_path)
{
  bool recursive = (options & BIND_RECURSIVE) != 0;
  bool mount_attrs_set = false;
  cleanup_free char *resolved_dest = NULL;
  cleanup_free char *dest_proc = NULL;

  dest_proc = fd_to_proc_path (dest_fd);

  /* If we are in a case-insensitive filesystem, mountinfo might contain a
   * different case combination of the path we requested to mount.
   * This is due to the fact that the kernel, as of the beginning of 2021,
   * populates mountinfo with whatever case combination first appeared in the
   * dcache; kernel developers plan to change this in future so that it
   * reflects the on-disk encoding instead.
   * To avoid throwing an error when this happens, we use readlink() result
   * instead of the provided @root_mount, so that we can compare the mountinfo
   * entries with the same case combination that the kernel is expected to
   * use. */
  resolved_dest = readlink_malloc (dest_proc);
  if (resolved_dest == NULL)
    {
      if (failing_path != NULL)
        *failing_path = steal_pointer (&dest_proc);

      return BIND_MOUNT_ERROR_READLINK_DEST_PROC_FD;
    }

  if (src_fd != -1)
    {
      cleanup_free char *src_proc = fd_to_proc_path (src_fd);

      if (mount (src_proc, dest_proc, NULL,
                 MS_SILENT | MS_BIND | (recursive ? MS_REC : 0), NULL) != 0)
        {
          int saved_errno = errno;

          if (saved_errno == ELOOP && dest_root != NULL && dest_path != NULL)
            {
              struct stat target_st;

              if (fstat (dest_fd, &target_st) == 0 &&
                  S_ISDIR (target_st.st_mode))
                {
                  unsigned long attempt_flags =
                    MS_SILENT | MS_BIND | (recursive ? MS_REC : 0);

                  if (mount_at_fd_path (src_proc, NULL, &attempt_flags, NULL,
                                        dest_root, dest_path, dest_fd, 0) == 0)
                    saved_errno = 0;
                  else
                    saved_errno = errno;
                }
              else if (mount_bind_on_fd_target (src_fd, dest_fd, dest_root,
                                                dest_path, options,
                                                &mount_attrs_set) == 0)
                saved_errno = 0;
              else
                saved_errno = errno;
            }

          if (saved_errno != 0)
            {
              if (failing_path != NULL)
                *failing_path = steal_pointer (&resolved_dest);

              errno = saved_errno;
              return BIND_MOUNT_ERROR_MOUNT;
            }
        }
    }

  if (mount_attrs_set)
    return BIND_MOUNT_SUCCESS;

  return mount_setattr_setup (resolved_dest, options, failing_path);
}

static bind_mount_result
mount_setattr_fallback (const char *resolved_dest,
                        bind_option_t options,
                        char **failing_path)
{
#if !USE_MOUNT_SETATTR_FALLBACK
  debug ("No mount_setattr fallback");
  (void) resolved_dest;
  (void) options;

  if (failing_path != NULL)
    *failing_path = xstrdup (resolved_dest);

  errno = ENOSYS;
  return BIND_MOUNT_ERROR_MOUNT_SETATTR;
#else
  bool readonly = (options & BIND_READONLY) != 0;
  bool devices = (options & BIND_DEVICES) != 0;
  bool recursive = (options & BIND_RECURSIVE) != 0;
  unsigned long current_flags, new_flags;
  cleanup_mount_tab MountTab mount_tab = NULL;
  int i;

  debug ("Remounting mount table entries (%s %s) on  \"%s\" %s",
         readonly ? "ro" : "rw",
         devices ? "dev" : "nodev",
         resolved_dest,
         recursive ? "recursively" : "only");

  mount_tab = parse_mountinfo (resolved_dest);
  if (mount_tab[0].mountpoint == NULL)
    {
      if (failing_path != NULL)
        *failing_path = xstrdup (resolved_dest);

      errno = EINVAL;
      return BIND_MOUNT_ERROR_FIND_DEST_MOUNT;
    }

  assert (path_equal (mount_tab[0].mountpoint, resolved_dest));
  current_flags = mount_tab[0].options;
  new_flags = current_flags | (devices ? 0 : MS_NODEV) | MS_NOSUID | (readonly ? MS_RDONLY : 0);
  if (new_flags != current_flags &&
      mount ("none", resolved_dest,
             NULL, MS_SILENT | MS_BIND | MS_REMOUNT | new_flags, NULL) != 0)
    {
      if (failing_path != NULL)
        *failing_path = xstrdup (resolved_dest);

      return BIND_MOUNT_ERROR_REMOUNT_DEST;
    }

  /* We need to work around the fact that a bind mount does not apply the flags, so we need to manually
   * apply the flags to all submounts in the recursive case.
   * Note: This does not apply the flags to mounts which are later propagated into this namespace.
   */
  if (recursive)
    {
      for (i = 1; mount_tab[i].mountpoint != NULL; i++)
        {
          debug ("Acting on submount %s", mount_tab[i].mountpoint);
          current_flags = mount_tab[i].options;
          new_flags = current_flags | (devices ? 0 : MS_NODEV) | MS_NOSUID | (readonly ? MS_RDONLY : 0);
          if (new_flags != current_flags &&
              mount ("none", mount_tab[i].mountpoint,
                     NULL, MS_SILENT | MS_BIND | MS_REMOUNT | new_flags, NULL) != 0)
            {
              /* If we can't read the mountpoint we can't remount it, but that should
                 be safe to ignore because its not something the user can access. */
              if (errno != EACCES)
                {
                  /* And if we don't need a security boundary, we can also
                   * ignore other remount errors for submounts. */
                  if (options & BIND_FAIL_OPEN)
                    {
                      warn ("Can't remount %s submount (%s), ignoring error",
                            mount_tab[i].mountpoint, strerror (errno));
                      continue;
                    }

                  if (failing_path != NULL)
                    *failing_path = xstrdup (mount_tab[i].mountpoint);

                  return BIND_MOUNT_ERROR_REMOUNT_SUBMOUNT;
                }
            }
        }
    }

  debug ("-> success");
  return BIND_MOUNT_SUCCESS;
#endif /* USE_MOUNT_SETATTR_FALLBACK */
}

/**
 * Return a string representing bind_mount_result, like strerror().
 * If want_errno_p is non-NULL, *want_errno_p is used to indicate whether
 * it would make sense to print strerror(saved_errno).
 */
static char *
bind_mount_result_to_string (bind_mount_result res,
                             const char *failing_path,
                             bool *want_errno_p)
{
  char *string = NULL;
  bool want_errno = true;

  switch (res)
    {
      case BIND_MOUNT_ERROR_MOUNT:
        string = xstrdup ("Unable to mount source on destination");
        break;

      case BIND_MOUNT_ERROR_READLINK_DEST_PROC_FD:
        string = xasprintf ("readlink(/proc/self/fd/N) for \"%s\"", failing_path);
        break;

      case BIND_MOUNT_ERROR_FIND_DEST_MOUNT:
        string = xasprintf ("Unable to find \"%s\" in mount table", failing_path);
        want_errno = false;
        break;

      case BIND_MOUNT_ERROR_REMOUNT_DEST:
        string = xasprintf ("Unable to remount destination \"%s\" with correct flags",
                            failing_path);
        break;

      case BIND_MOUNT_ERROR_REMOUNT_SUBMOUNT:
        string = xasprintf ("Unable to apply mount flags: remount \"%s\"",
                            failing_path);
        break;

      case BIND_MOUNT_ERROR_OPEN_FD:
        string = xasprintf ("Unable to open destination O_PATH fd \"%s\"",
                            failing_path);
        break;

      case BIND_MOUNT_ERROR_MOUNT_SETATTR:
        string = xasprintf ("mount_setattr() failed at \"%s\"", failing_path);
        break;

      case BIND_MOUNT_SUCCESS:
        string = xstrdup ("Success");
        break;

      default:
        string = xstrdup ("(unknown/invalid bind_mount_result)");
        break;
    }

  if (want_errno_p != NULL)
    *want_errno_p = want_errno;

  return string;
}

void
die_with_bind_result (bind_mount_result res,
                      int               saved_errno,
                      const char       *failing_path,
                      const char       *format,
                      ...)
{
  va_list args;
  bool want_errno = true;
  char *message;

  if (bwrap_level_prefix)
    fprintf (stderr, "<%d>", LOG_ERR);

  fprintf (stderr, "bwrap: ");

  va_start (args, format);
  vfprintf (stderr, format, args);
  va_end (args);

  message = bind_mount_result_to_string (res, failing_path, &want_errno);
  fprintf (stderr, ": %s", message);
  /* message is leaked, but we're exiting unsuccessfully anyway, so ignore */

  if (want_errno)
    {
      switch (res)
        {
          case BIND_MOUNT_ERROR_MOUNT:
          case BIND_MOUNT_ERROR_REMOUNT_DEST:
          case BIND_MOUNT_ERROR_REMOUNT_SUBMOUNT:
            fprintf (stderr, ": %s", mount_strerror (saved_errno));
            break;

          case BIND_MOUNT_ERROR_READLINK_DEST_PROC_FD:
          case BIND_MOUNT_ERROR_FIND_DEST_MOUNT:
          case BIND_MOUNT_ERROR_OPEN_FD:
          case BIND_MOUNT_ERROR_MOUNT_SETATTR:
          case BIND_MOUNT_SUCCESS:
          default:
            fprintf (stderr, ": %s", strerror (saved_errno));
        }
    }

  fprintf (stderr, "\n");
  exit (1);
}

static bind_mount_result
mount_setattr_setup (const char *resolved_dest,
                     bind_option_t options,
                     char **failing_path)
{
  static bool mount_attr_supported = true;
  bool readonly = (options & BIND_READONLY) != 0;
  bool devices = (options & BIND_DEVICES) != 0;
  bool recursive = (options & BIND_RECURSIVE) != 0;

  if (mount_attr_supported && !opt_force_mount_setattr_fallback)
    {
      struct mount_attr attr = {
        .attr_clr = 0,
        .attr_set = MOUNT_ATTR_NOSUID,
      };

      debug ("Setting mount attributes (%s %s) on  \"%s\" %s",
             readonly ? "ro" : "rw",
             devices ? "dev" : "nodev",
             resolved_dest,
             recursive ? "recursively" : "only");

      if (!devices)
        attr.attr_set |= MOUNT_ATTR_NODEV;

      if (readonly)
        attr.attr_set |= MOUNT_ATTR_RDONLY;

      unsigned int setattr_flags = AT_EMPTY_PATH;

      if (recursive)
        setattr_flags |= AT_RECURSIVE;

      /* reopen dest_fd after mount() */
      cleanup_fd int resolved_dest_fd =
        TEMP_FAILURE_RETRY(open(resolved_dest, O_PATH | O_CLOEXEC));
      if (resolved_dest_fd < 0)
        {
          if (failing_path != NULL)
            *failing_path = xstrdup (resolved_dest);

          return BIND_MOUNT_ERROR_OPEN_FD;
        }

      if (mount_setattr_wrapper (resolved_dest_fd, "", setattr_flags, &attr, sizeof(attr)) == 0)
        {
          debug ("-> success");
          return BIND_MOUNT_SUCCESS;
        }
      else if (errno != ENOSYS)
        {
          if (failing_path != NULL)
            *failing_path = xstrdup (resolved_dest);
          return BIND_MOUNT_ERROR_MOUNT_SETATTR;
        }

      debug ("-> Falling back");
    }
  /* mount_setattr(2) isn't available, so we'll have to do this the hard way: */
  mount_attr_supported = false;
  return mount_setattr_fallback (resolved_dest, options, failing_path);
}
