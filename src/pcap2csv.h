/**
 * Copyright (C) by J.Z. 2024-08-25 17:52
 * Distributed under terms of the MIT license.
 */

#ifndef __PCAP2CSV_H__
#define __PCAP2CSV_H__

#include <unordered_set>
#include <string>
#include <map>
#include <iostream>
#include <fstream>

#include "flow.h"
#include "pcap_reader.h"
#include "feature.h"
#include "ozstream.hpp"
#include "izstream.hpp"

#include "csv.hpp"

#define FLOW_TIMEOUT 60000000  // 60s

class PCAP2CSV {
private:
    int m_min_num_pkts;
    bool m_write_header;
    std::unordered_map<std::string, std::string> m_flow_to_label;
    std::map<std::string, Flow> m_flows;
    std::vector<Flow> m_fin_flows;

public:
    PCAP2CSV(const int min_num_pkts, const bool write_header = true)
        : m_min_num_pkts(min_num_pkts), m_write_header(write_header) {}

private:
    void finalize_flow(Flow &&flow) {
        if (flow.packet_count() > 1) m_fin_flows.push_back(std::move(flow));
        m_flows.erase(flow.get_flow_id());
    }

    void handle_fin_rst_flags(Flow &flow, Packet &&pkt) {
        flow.add_packet(std::move(pkt));
        if ((pkt.has_flag_fin() && flow.get_flag_count("FIN") > 1) ||
            pkt.has_flag_rst())
            finalize_flow(std::move(flow));
    }

    std::string get_label(const std::string flow_id) const {
        if (m_flow_to_label.count(flow_id)) return m_flow_to_label.at(flow_id);
        return "UNKNOWN";
    }

    int dump_active_flows(zstream::ogzstream &csv) const {
        int total = 0;
        for (auto &[key, flow] : m_flows) {
            // only dump flows with more than 1 pkt, but ddos maybe just 1 pkt
            if (flow.packet_count() >= m_min_num_pkts) {
                csv << flow.dump_features() << std::endl;
                ++total;
            }
        }
        return total;
    }

    int dump_fin_flows(zstream::ogzstream &csv) const {
        int total = 0;
        for (auto &flow : m_fin_flows) {
            // only dump flows with more than 1 pkt, but ddos maybe just 1 pkt
            if (flow.packet_count() >= m_min_num_pkts) {
                csv << flow.dump_features() << std::endl;
                ++total;
            }
        }
        return total;
    }

public:
    void load_flow_labels(const std::string filename) {
        if (filename.empty()) return;

        csv::CSVFormat format;
        format.no_header().trim({' ', '\t'});
        // std::ifstream os(filename);
        // zstream::igzstream fr(os);
        csv::CSVReader reader(filename, format);
        for (csv::CSVRow &row : reader) m_flow_to_label[row[0].get()] = row[1].get();
    }

    std::pair<int, int> process_pcap(const std::string filename) {
        PacketReader pkt_reader(filename);

        int bad_pkts = 0, total_pkts = 0;
        while (true) {
            Packet pkt = pkt_reader.next_packet();
            if (pkt_reader.is_eof()) break;
            if (pkt.empty()) {
                ++bad_pkts;
                continue;
            }
            ++total_pkts;

            std::string flow_id = pkt.generate_flow_id();
            if (m_flows.count(flow_id)) {
                Flow &flow = m_flows[flow_id];

                if (pkt.get_timestamp() - flow.get_start_time() > FLOW_TIMEOUT) {
                    // flow is timeout, start to record a new flow
                    finalize_flow(std::move(flow));
                    m_flows[flow_id] = std::move(Flow(pkt, get_label(flow_id)));
                } else if (pkt.has_flag_fin() || pkt.has_flag_rst()) {
                    // finished or reset
                    handle_fin_rst_flags(flow, std::move(pkt));
                } else {
                    // handle a regular packet
                    flow.add_packet(std::move(pkt));
                }
            } else {
                m_flows[flow_id] = std::move(Flow(pkt, get_label(flow_id)));
            }
        }
        return std::make_pair(bad_pkts, total_pkts);
    }

    /**
     * dump all flows features to a gzipped CSV file
     * Args:
     *     filename: full path to same the csv data in gzip format
     */
    void save_features(const std::string filename) const {
        std::ofstream os(filename);
        zstream::ogzstream csv(os);

        // write feature header
        if (m_write_header) {
            FlowFeatureInfo flow_features;
            csv << flow_features.getHeader() << std::endl;
        }
        int num_act_flows = dump_active_flows(csv);
        int num_fin_flows = dump_fin_flows(csv);
        csv.close();

        std::cout << "Saved to " << filename << std::endl
                  << "total flows: " << (num_act_flows + num_fin_flows)
                  << "\n    active flows: " << num_act_flows
                  << "\n    finished flows: " << num_fin_flows << std::endl;
    }

}; /* PCAP2CSV */

#endif /* __PCAP2CSV_H__ */
