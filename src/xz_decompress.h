/**\file    xz_decompress.h
 * \ingroup Misc
 */
#pragma once

int         XZ_decompress (const char *from_file, const char *to_file);
const char *XZ_strerror (int rc);
