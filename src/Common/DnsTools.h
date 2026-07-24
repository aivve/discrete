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

#pragma once

#include <string>
#include <vector>

namespace Common {

bool fetch_dns_txt(const std::string domain, std::vector<std::string>&records);

// Join the character-strings of one TXT record's RDATA into a single string.
//
// A TXT record's RDATA is a SEQUENCE of character-strings, each a length byte
// followed by that many bytes (max 255 each). Any record longer than 255 bytes
// — which every signed checkpoint record is, at ~3.4 KB — is split across
// several of them and must be joined back together. Returns false if the RDATA
// is malformed (a length byte runs past the end of the record), in which case
// `out` is left empty.
//
// Lives outside the platform #ifdef so it is unit-testable on every host, not
// just the POSIX one whose resolver path consumes it.
bool joinTxtRdata(const unsigned char* rdata, size_t rdlen, std::string& out);

}
