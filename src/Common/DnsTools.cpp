// Copyright (c) 2017-2026, Karbo developers
//
// This file is part of Karbo.
//
// Karbo is free software: you can redistribute it and/or modify
// it under the terms of the GNU Lesser General Public License as published by
// the Free Software Foundation, either version 3 of the License, or
// (at your option) any later version.
//
// Karbo is distributed in the hope that it will be useful,
// but WITHOUT ANY WARRANTY; without even the implied warranty of
// MERCHANTABILITY or FITNESS FOR A PARTICULAR PURPOSE.  See the
// GNU Lesser General Public License for more details.
//
// You should have received a copy of the GNU Lesser General Public License
// along with Karbo. If not, see <http://www.gnu.org/licenses/>.

#include <condition_variable>
#include <future>
#include <memory>
#include <mutex>
#include <functional>
#include <iostream>
#include <cstring>
#include <string>
#include <vector>
#include <map>
#include <boost/program_options/variables_map.hpp>
#include <iostream>
#ifdef _WIN32
#include <Windows.h>
#include <io.h>
//#include <crtdbg.h>
//#include <winsock2.h>
#include <windns.h>
#include <Rpc.h>
#else
#include <arpa/nameser.h>
#include <sys/types.h>
#include <sys/socket.h>
#include <netinet/in.h>
#include <resolv.h>
#include <netdb.h>
#include <unistd.h>
#endif
#include "DnsTools.h"

namespace Common {

bool joinTxtRdata(const unsigned char* rdata, size_t rdlen, std::string& out) {
  out.clear();
  size_t pos = 0;
  while (pos < rdlen) {
    const size_t chunk = rdata[pos];
    if (pos + 1 + chunk > rdlen) {
      // A length byte runs past the end of the record. Refuse the whole record
      // rather than reading out of bounds or returning a partial signature.
      out.clear();
      return false;
    }
    out.append(reinterpret_cast<const char*>(rdata + pos + 1), chunk);
    pos += 1 + chunk;
  }
  return true;
}

#if defined(__ANDROID__)
  // Android API 28 does not expose res_query in the public NDK headers.
  // DNS TXT checkpoint lookups are disabled; the daemon falls back to
  // hard-coded checkpoints embedded at compile time.
  //
  // FIX: signature must match the header declaration exactly (by value, not
  // by const-ref) to avoid creating a second overload that makes every call
  // site ambiguous.
  bool fetch_dns_txt(const std::string /*url*/,
                     std::vector<std::string>& /*records*/) {
    return false;
  }

#else  // !__ANDROID__

  bool fetch_dns_txt(const std::string domain, std::vector<std::string>&records) {
    using namespace std;

#ifdef _WIN32

#pragma comment(lib, "Ws2_32.lib")
#pragma comment(lib, "Dnsapi.lib")

    PDNS_RECORD pDnsRecord;          //Pointer to DNS_RECORD structure.

    {
      WORD type = DNS_TYPE_TEXT;

      if (0 != DnsQuery_A(domain.c_str(), type, DNS_QUERY_BYPASS_CACHE, NULL, &pDnsRecord, NULL))
      {
        cerr << "Error querying: '" << domain << "'" << endl;
        return false;
      }
    }

    PDNS_RECORD it;
    map<WORD, function<void(void)>> callbacks;

    callbacks[DNS_TYPE_TEXT] = [&it, &records](void) -> void {
      std::string record;
      for (DWORD i = 0; i < it->Data.TXT.dwStringCount; i++) {
        if (it->Data.TXT.pStringArray[i] != nullptr) {
          record += it->Data.TXT.pStringArray[i];
        }
      }
      records.push_back(record);
    };

    for (it = pDnsRecord; it != NULL; it = it->pNext) {
      if (callbacks.count(it->wType)) {
        callbacks[it->wType]();
      }
    }
    DnsRecordListFree(pDnsRecord, DnsFreeRecordListDeep);
#else

    res_init();
    ns_msg nsMsg;
    int response;
    // A signed checkpoint record is ~3.4 KB, and several of them (one per
    // pinned height) are served from the same name, so the whole response can
    // run to tens of kilobytes. The old 4096-byte buffer truncated that. Size
    // it to the DNS protocol maximum for a single message (65535 bytes over
    // TCP); the resolver falls back to TCP on its own when the UDP answer comes
    // back with the TC bit set. Heap-allocated to keep it off the stack.
    std::vector<unsigned char> query_buffer(65536);
    {
      ns_type type = ns_t_txt;

      const char * c_domain = (domain).c_str();
      response = res_query(c_domain, 1, type, query_buffer.data(),
                           static_cast<int>(query_buffer.size()));

      if (response < 0)
        return false;
      if (static_cast<size_t>(response) > query_buffer.size())
        return false;  // answer did not fit; treat as a failed lookup
    }

    ns_initparse(query_buffer.data(), response, &nsMsg);

    map<ns_type, function<void(const ns_rr &rr)>> callbacks;

    callbacks[ns_t_txt] = [&nsMsg, &records](const ns_rr &rr) -> void {
      // Join every character-string in this record. Reading only the first
      // chunk — as this did previously — silently truncated every signed
      // checkpoint record to 255 bytes on Linux/macOS, so the signature never
      // verified there. The Windows path above already concatenates, which is
      // why this only ever broke on POSIX.
      std::string record;
      if (joinTxtRdata(ns_rr_rdata(rr), ns_rr_rdlen(rr), record) && !record.empty()) {
        records.push_back(record);
      }
    };

    for (int x = 0; x < ns_msg_count(nsMsg, ns_s_an); x++) {
      ns_rr rr;
      ns_parserr(&nsMsg, ns_s_an, x, &rr);
      ns_type type = ns_rr_type(rr);
      if (callbacks.count(type)) {
        callbacks[type](rr);
      }
    }

#endif
    if (records.empty())
      return false;

    return true;
  }

#endif  // !__ANDROID__

}
