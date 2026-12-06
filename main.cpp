#include <algorithm>
#include <cmath>
#include <cstdint>
#include <cstring>
#include <filesystem>
#include <fstream>
#include <iomanip>
#include <iostream>
#include <string>
#include <vector>

namespace fs = std::filesystem;

struct PeStats {
    bool valid = false;
    bool is_64 = false;
    bool is_dll = false;
    bool is_dotnet = false;
    bool has_pdb = false;
    uint64_t file_size = 0;
    uint32_t entry_rva = 0;
    uint16_t section_count = 0;
    double avg_entropy = 0.0;
    double text_entropy = 0.0;
    size_t ascii_strings = 0;
    std::vector<std::string> sections;
};

static uint16_t rd16(const uint8_t* p) {
    uint16_t v = 0;
    std::memcpy(&v, p, sizeof(v));
    return v;
}

static uint32_t rd32(const uint8_t* p) {
    uint32_t v = 0;
    std::memcpy(&v, p, sizeof(v));
    return v;
}

static double calc_entropy(const uint8_t* data, size_t len) {
    if (!data || len == 0) return 0.0;
    size_t counts[256] = {};
    for (size_t i = 0; i < len; ++i) counts[data[i]]++;
    double ent = 0.0;
    double dlen = static_cast<double>(len);
    for (size_t c : counts) {
        if (c == 0) continue;
        double p = static_cast<double>(c) / dlen;
        ent -= p * std::log2(p);
    }
    return ent;
}

static size_t count_ascii_strings(const std::vector<uint8_t>& buf, size_t min_len = 6) {
    size_t count = 0;
    size_t run = 0;
    for (uint8_t b : buf) {
        if (b >= 0x20 && b <= 0x7E) {
            ++run;
        } else {
            if (run >= min_len) ++count;
            run = 0;
        }
    }
    if (run >= min_len) ++count;
    return count;
}

static bool contains_pdb_hint(const std::vector<uint8_t>& buf) {
    const char* needles[] = {".pdb", ".PDB", "RSDS"};
    for (const char* n : needles) {
        size_t nlen = std::strlen(n);
        auto it = std::search(buf.begin(), buf.end(), n, n + nlen);
        if (it != buf.end()) return true;
    }
    return false;
}

static PeStats analyze_pe(const fs::path& path) {
    PeStats st;
    std::ifstream in(path, std::ios::binary);
    if (!in) return st;

    in.seekg(0, std::ios::end);
    std::streamsize sz = in.tellg();
    if (sz < 0x100) return st;
    in.seekg(0, std::ios::beg);

    std::vector<uint8_t> buf(static_cast<size_t>(sz));
    if (!in.read(reinterpret_cast<char*>(buf.data()), sz)) return st;

    st.file_size = buf.size();
    if (rd16(buf.data()) != 0x5A4D) return st;

    uint32_t pe_off = rd32(buf.data() + 0x3C);
    if (pe_off + 24 > buf.size()) return st;
    if (rd32(buf.data() + pe_off) != 0x00004550) return st;

    const uint8_t* coff = buf.data() + pe_off + 4;
    st.section_count = rd16(coff + 2);
    uint16_t opt_size = rd16(coff + 16);
    uint16_t chars = rd16(coff + 18);
    st.is_dll = (chars & 0x2000) != 0;

    size_t opt_off = pe_off + 24;
    if (opt_off + opt_size > buf.size() || opt_size < 24) return st;

    uint16_t magic = rd16(buf.data() + opt_off);
    st.is_64 = (magic == 0x20B);
    st.entry_rva = rd32(buf.data() + opt_off + 16);

    size_t dd_off = opt_off + (st.is_64 ? 112 : 96);
    if (dd_off + 15 * 8 <= opt_off + opt_size) {
        uint32_t com_rva = rd32(buf.data() + dd_off + 14 * 8);
        uint32_t com_sz = rd32(buf.data() + dd_off + 14 * 8 + 4);
        st.is_dotnet = (com_rva != 0 && com_sz != 0);
    }

    size_t sec_off = opt_off + opt_size;
    for (uint16_t i = 0; i < st.section_count; ++i) {
        size_t cur = sec_off + i * 40;
        if (cur + 40 > buf.size()) break;
        char name_buf[9] = {};
        std::memcpy(name_buf, buf.data() + cur, 8);
        std::string sname(name_buf);
        st.sections.push_back(sname);

        uint32_t raw_sz = rd32(buf.data() + cur + 16);
        uint32_t raw_ptr = rd32(buf.data() + cur + 20);
        if (sname == ".text" && raw_ptr + raw_sz <= buf.size() && raw_sz > 0) {
            st.text_entropy = calc_entropy(buf.data() + raw_ptr, raw_sz);
        }
    }

    st.avg_entropy = calc_entropy(buf.data(), buf.size());
    st.ascii_strings = count_ascii_strings(buf);
    st.has_pdb = contains_pdb_hint(buf);
    st.valid = true;
    return st;
}

static void print_single(const fs::path& p, const PeStats& s) {
    std::cout << "[cprot-verify] File: " << p.filename().string() << "\n"
              << "  Type:         " << (s.is_dll ? "DLL" : "EXE")
              << " (" << (s.is_64 ? "x64 / PE32+" : "x86 / PE32") << (s.is_dotnet ? ", .NET" : ", Native") << ")\n"
              << "  Size:         " << (s.file_size / 1024) << " KB (" << s.file_size << " B)\n"
              << "  Sections:     " << s.section_count << "\n"
              << "  Entry RVA:    0x" << std::hex << s.entry_rva << std::dec << "\n"
              << std::fixed << std::setprecision(2)
              << "  Entropy:      " << s.avg_entropy << " bits/byte"
              << (s.text_entropy > 0.0 ? " (.text: " + std::to_string(s.text_entropy).substr(0, 4) + ")" : "") << "\n"
              << "  Strings (>=6):" << " " << s.ascii_strings << "\n"
              << "  PDB Hints:    " << (s.has_pdb ? "Yes (consider stripping)" : "None") << "\n";
}

static void print_diff(const fs::path& orig_p, const PeStats& a, const fs::path& prot_p, const PeStats& b) {
    long long str_diff = static_cast<long long>(b.ascii_strings) - static_cast<long long>(a.ascii_strings);
    double str_pct = a.ascii_strings > 0 ? (static_cast<double>(str_diff) * 100.0 / static_cast<double>(a.ascii_strings)) : 0.0;

    std::cout << "[cprot-verify] Before / After Protection Comparison\n"
              << "  Original:  " << orig_p.filename().string() << "\n"
              << "  Protected: " << prot_p.filename().string() << "\n\n"
              << std::fixed << std::setprecision(2)
              << "  Type:      " << (a.is_dll ? "DLL" : "EXE") << " (" << (a.is_64 ? "x64" : "x86") << ")\n"
              << "  Size:      " << (a.file_size / 1024) << " KB -> " << (b.file_size / 1024) << " KB\n"
              << "  Sections:  " << a.section_count << " -> " << b.section_count << "\n"
              << "  Entry RVA: 0x" << std::hex << a.entry_rva << " -> 0x" << b.entry_rva << std::dec << "\n"
              << "  Entropy:   " << a.avg_entropy << " -> " << b.avg_entropy << " bits/byte\n"
              << "  Strings:   " << a.ascii_strings << " -> " << b.ascii_strings
              << " (" << (str_pct > 0 ? "+" : "") << str_pct << "%)\n"
              << "  PDB Hints: " << (a.has_pdb ? "Yes" : "None") << " -> " << (b.has_pdb ? "Yes" : "Stripped") << "\n";
}

int main(int argc, char** argv) {
    if (argc < 2 || std::string(argv[1]) == "-h" || std::string(argv[1]) == "--help") {
        std::cout << "Usage:\n"
                  << "  cprot-verify <file.exe|file.dll>\n"
                  << "  cprot-verify <original.exe|dll> <protected.exe|dll>\n";
        return 0;
    }

    fs::path p1 = argv[1];
    PeStats s1 = analyze_pe(p1);
    if (!s1.valid) {
        std::cerr << "[error] Invalid or unreadable PE file: " << p1 << "\n";
        return 1;
    }

    if (argc >= 3) {
        fs::path p2 = argv[2];
        PeStats s2 = analyze_pe(p2);
        if (!s2.valid) {
            std::cerr << "[error] Invalid or unreadable PE file: " << p2 << "\n";
            return 1;
        }
        print_diff(p1, s1, p2, s2);
    } else {
        print_single(p1, s1);
    }
    return 0;
}
