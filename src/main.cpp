#include <chrono>

#include "pcap2csv.h"

#include <gflags/gflags.h>  // include gflags at last

DEFINE_string(pcap, "", "input pcap file name");
DEFINE_string(label, "", "input label file name");
DEFINE_string(csv, "feature.csv.gz", "output gzipped csv file name");
DEFINE_int32(min_num_pkts, 2, "minimum number of packets in a flow");
DEFINE_bool(header, true, "save header or not");

int main(int argc, char **argv) {
    gflags::SetUsageMessage("usage:");
    gflags::ParseCommandLineFlags(&argc, &argv, true);
    auto start = std::chrono::high_resolution_clock::now();

    PCAP2CSV pcap2csv(FLAGS_min_num_pkts, FLAGS_header);
    pcap2csv.load_flow_labels(FLAGS_label);
    auto rst = pcap2csv.process_pcap(FLAGS_pcap);
    pcap2csv.save_features(FLAGS_csv);

    std::cout << "bad packets: " << rst.first << "  total packets: " << rst.second
              << std::endl;

    auto end = std::chrono::high_resolution_clock::now();
    auto elapsed =
        std::chrono::duration_cast<std::chrono::duration<double>>(end - start);
    std::printf("cost time: %fs\n\n", elapsed.count());

    // Exit app with normal exit code
    gflags::ShutDownCommandLineFlags();
    return 0;
}
