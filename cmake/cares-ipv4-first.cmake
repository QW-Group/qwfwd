# Adapt the pinned c-ares dual-stack lookup without changing its hosts file or
# search list handling. Keep the patched source in the build directory.
get_target_property(cares_target c-ares::cares_static ALIASED_TARGET)
get_target_property(cares_sources ${cares_target} SOURCES)
list(FIND cares_sources ares_getaddrinfo.c addrinfo_index)
if(addrinfo_index EQUAL -1)
    message(FATAL_ERROR "Unable to locate the c-ares getaddrinfo source")
endif()

set(addrinfo_source "${cares_SOURCE_DIR}/src/lib/ares_getaddrinfo.c")
set_property(DIRECTORY APPEND PROPERTY CMAKE_CONFIGURE_DEPENDS "${addrinfo_source}")
file(READ "${addrinfo_source}" addrinfo_original)

string(REPLACE [=[
  int    sent_family; /* this family is what was is being used */
]=] [=[
  int           sent_family;
  ares_status_t a_status; /* A result for the current search candidate */
]=] addrinfo_with_status "${addrinfo_original}")

# Start each search candidate with A. AF_INET and AF_INET6 queries keep their
# original paths, with sent_family left at its initial value of -1.
string(REPLACE [=[
    case AF_UNSPEC:
      hquery->remaining += 2;
      ares_query_nolock(hquery->channel, name, ARES_CLASS_IN, ARES_REC_TYPE_A,
                        host_callback, hquery, &hquery->qid_a);
      ares_query_nolock(hquery->channel, name, ARES_CLASS_IN,
                        ARES_REC_TYPE_AAAA, host_callback, hquery,
                        &hquery->qid_aaaa);
]=] [=[
    case AF_UNSPEC:
      hquery->sent_family = AF_INET;
      hquery->remaining += 1;
      ares_query_nolock(hquery->channel, name, ARES_CLASS_IN, ARES_REC_TYPE_A,
                        host_callback, hquery, &hquery->qid_a);
]=] addrinfo_patched "${addrinfo_with_status}")

# Try AAAA for the same candidate before the existing search logic can advance.
string(REPLACE [=[
  if (!hquery->remaining) {
    if (status == ARES_EDESTRUCTION || status == ARES_ECANCELLED) {
]=] [=[
  if (!hquery->ai->nodes && status != ARES_EDESTRUCTION &&
      status != ARES_ECANCELLED && status != ARES_ENOMEM &&
      addinfostatus != ARES_ENOMEM) {
    if (hquery->sent_family == AF_INET &&
        (addinfostatus == ARES_SUCCESS || addinfostatus == ARES_ENODATA)) {
      hquery->a_status = status == ARES_SUCCESS ? addinfostatus : status;
      hquery->sent_family = AF_INET6;
      hquery->remaining += 1;
      ares_query_nolock(hquery->channel,
                        hquery->names[hquery->next_name_idx - 1], ARES_CLASS_IN,
                        ARES_REC_TYPE_AAAA, host_callback, hquery,
                        &hquery->qid_aaaa);
      return;
    }

    if (hquery->sent_family == AF_INET6) {
      /* No address from either family. Apply the usual search rules to A. */
      status = hquery->a_status;
      addinfostatus = ARES_SUCCESS;
    }
  }

  if (!hquery->remaining) {
    if (status == ARES_EDESTRUCTION || status == ARES_ECANCELLED) {
]=] addrinfo_final "${addrinfo_patched}")

if(addrinfo_original STREQUAL addrinfo_with_status OR
   addrinfo_with_status STREQUAL addrinfo_patched OR
   addrinfo_patched STREQUAL addrinfo_final)
    message(FATAL_ERROR "The c-ares IPv4-first adaptation must be updated for this c-ares source")
endif()

set(addrinfo_generated "${CMAKE_CURRENT_BINARY_DIR}/cares-ipv4-first/ares_getaddrinfo.c")
configure_file("${CMAKE_CURRENT_LIST_DIR}/cares-getaddrinfo.c.in" "${addrinfo_generated}" @ONLY)
list(REMOVE_AT cares_sources ${addrinfo_index})
list(APPEND cares_sources "${addrinfo_generated}")
set_property(TARGET ${cares_target} PROPERTY SOURCES "${cares_sources}")
