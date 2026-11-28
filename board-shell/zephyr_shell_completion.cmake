# SPDX-License-Identifier: Apache-2.0
# Local patch for Zephyr v4.5.0 (41d10b59730406bbab4ca9f1fbbe9e96aafb4966).
# Replace one translation unit in the existing library so USB and TLS use the same editor.
function(board_shell_patch_completion)
  set(shell_dir "${ZEPHYR_BASE}/subsys/shell")
  set(upstream "${shell_dir}/shell.c")
  set(patched "${CMAKE_CURRENT_BINARY_DIR}/board-shell-patched/shell.c")
  set_property(DIRECTORY APPEND PROPERTY CMAKE_CONFIGURE_DEPENDS "${upstream}")
  file(READ "${upstream}" source)
  string(REPLACE "\r\n" "\n" source "${source}")
  string(SHA256 upstream_sha256 "${source}")
  if(NOT upstream_sha256 STREQUAL "379c34ea534bf9a30a4e8477a3b2e35fd90862d8b1378db2c77938797e1a57de")
    message(FATAL_ERROR "Unexpected Zephyr shell.c; review the board-shell completion patch against the new source")
  endif()

  set(before [=[
	columns = (sh->ctx->vt100_ctx.cons.terminal_wid
			- z_shell_strlen(tab)) / longest_option;
	__ASSERT_NO_MSG(columns != 0);
]=])
  set(after [=[
	columns = shell_completion_columns(sh->ctx->vt100_ctx.cons.terminal_wid,
					   z_shell_strlen(tab), longest_option);
]=])
  string(FIND "${source}" "${before}" patch_offset)
  if(patch_offset EQUAL -1)
    message(FATAL_ERROR "Board-shell completion patch context did not match pinned source")
  endif()
  string(REPLACE "#include \"shell_ops.h\"" "#include \"shell_ops.h\"\n#include \"shell_completion_layout.h\"" source "${source}")
  string(REPLACE "${before}" "${after}" source "${source}")
  file(CONFIGURE OUTPUT "${patched}" CONTENT "${source}" @ONLY NEWLINE_STYLE UNIX)

  get_target_property(sources zephyr SOURCES)
  list(FIND sources "${upstream}" index)
  if(index EQUAL -1)
    message(FATAL_ERROR "Expected upstream shell.c on the Zephyr library target")
  endif()
  list(REMOVE_AT sources ${index})
  if(upstream IN_LIST sources)
    message(FATAL_ERROR "Upstream shell.c is listed twice on the Zephyr library target")
  endif()
  list(INSERT sources ${index} "${patched}")
  set_property(TARGET zephyr PROPERTY SOURCES "${sources}")
  set_source_files_properties("${patched}" TARGET_DIRECTORY zephyr PROPERTIES
    INCLUDE_DIRECTORIES "${shell_dir};${CMAKE_CURRENT_FUNCTION_LIST_DIR}")
  message(STATUS "Board-shell completion patch: ${patched} (upstream SHA-256 ${upstream_sha256})")
endfunction()
