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
 * MERCHANTABILITY or FITNESS FOR A PARTICULAR PURPOSE.  See the GNU
 * Lesser General Public License for more details.
 *
 * You should have received a copy of the GNU Lesser General Public
 * License along with this library. If not, see <http://www.gnu.org/licenses/>.
 *
 */

#pragma once

#include "utils.h"

typedef enum {
  BIND_READONLY = (1 << 0),
  BIND_DEVICES = (1 << 2),
  BIND_RECURSIVE = (1 << 3),
  BIND_FAIL_OPEN = (1 << 4),
} bind_option_t;

typedef enum
{
  BIND_MOUNT_SUCCESS = 0,
  BIND_MOUNT_ERROR_MOUNT,
  BIND_MOUNT_ERROR_READLINK_DEST_PROC_FD,
  BIND_MOUNT_ERROR_FIND_DEST_MOUNT,
  BIND_MOUNT_ERROR_REMOUNT_DEST,
  BIND_MOUNT_ERROR_REMOUNT_SUBMOUNT,
  BIND_MOUNT_ERROR_OPEN_FD,
  BIND_MOUNT_ERROR_MOUNT_SETATTR,
} bind_mount_result;

/* Retry a new filesystem mount with policy-required restrictive flags only
 * when the original mount is denied with EPERM. */
int mount_with_policy_flags (const char *source,
                             const char *target,
                             const char *type,
                             unsigned long flags,
                             const void *data,
                             const char *target_display,
                             unsigned long restrictive_flags);

bind_mount_result bind_mount (const char   *src,
                              const char   *dest,
                              bind_option_t options,
                              char        **failing_path);

bind_mount_result bind_mount_fd (int           src_fd,
                                 int           dest_fd,
                                 const char   *dest_root,
                                 const char   *dest_path,
                                 bind_option_t options,
                                 char        **failing_path);

int mount_with_policy_fallback (const char *source,
                                const char *type,
                                unsigned long flags,
                                const void *data,
                                const char *target_root,
                                const char *target_path,
                                int target_fd,
                                unsigned long restrictive_flags);

void die_with_bind_result (bind_mount_result res,
                           int               saved_errno,
                           const char       *failing_path,
                           const char       *format,
                           ...)
  __attribute__((__noreturn__))
  __attribute__((format (printf, 4, 5)));
