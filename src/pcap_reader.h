#ifndef __PACKET_READER_H__
#define __PACKET_READER_H__

#include <iostream>
#include <cstdlib>
#include <cstdio>
#include <cstring>
#include <vector>
#include <cassert>
#include <string>
#include <sstream>
#include <stdexcept>

#include <PcapFileDevice.h>
#include <SystemUtils.h>
#include <Packet.h>
#include <EthLayer.h>
#include <IPv4Layer.h>
#include <IPv6Layer.h>
#include <TcpLayer.h>
#include <UdpLayer.h>

#include "packet.h"

class PacketReader {
private:
    pcpp::IFileReaderDevice *reader = nullptr;
    pcpp::RawPacket raw_pkt;
    bool eof = false;

public:
    PacketReader(const std::string &filename) {
        reader = pcpp::IFileReaderDevice::getReader(filename);
        if (reader == NULL)
            throw std::runtime_error("Error reading pcap file: " + filename);
        if (!reader->open())
            throw std::runtime_error("Error opening pcap file: " + filename);
    }

    ~PacketReader() {
        if (reader) {
            reader->close();
            delete reader;
        }
    }

    Packet next_packet() {
        Packet pkt_info;
        try {
            if (!reader->getNextPacket(raw_pkt)) {
                eof = true;
                return pkt_info;
            }

            auto ts = raw_pkt.getPacketTimeStamp();
            // microseconds: 1 microsecond = 1e-6 second
            pkt_info.set_timestamp(ts.tv_sec * 1000000 + ts.tv_nsec / 1000);

            pcpp::Packet parsed_pkt(&raw_pkt);

            if (parsed_pkt.isPacketOfType(pcpp::IPv4)) {
                // IP Layer
                pcpp::IPv4Layer *ip_layer =
                    parsed_pkt.getLayerOfType<pcpp::IPv4Layer>();
                if (ip_layer == NULL)
                    throw std::runtime_error("cannot find IPv4 layer");
                get_ipv4_info(pkt_info, ip_layer);
            } else if (parsed_pkt.isPacketOfType(pcpp::IPv6)) {
                pcpp::IPv6Layer *ip_layer =
                    parsed_pkt.getLayerOfType<pcpp::IPv6Layer>();
                if (ip_layer == NULL)
                    throw std::runtime_error("cannot find IPv6 layer");
                get_ipv6_info(pkt_info, ip_layer);
            }

            if (parsed_pkt.isPacketOfType(pcpp::TCP)) {
                pcpp::TcpLayer *tcp_layer =
                    parsed_pkt.getLayerOfType<pcpp::TcpLayer>();
                if (tcp_layer == NULL)
                    throw std::runtime_error("cannot find TCP layer");
                set_tcp_info(pkt_info, tcp_layer);
            } else if (parsed_pkt.isPacketOfType(pcpp::UDP)) {
                pcpp::UdpLayer *udp_layer =
                    parsed_pkt.getLayerOfType<pcpp::UdpLayer>();
                if (udp_layer == NULL)
                    throw std::runtime_error("cannot find UDP layer");
                set_udp_info(pkt_info, udp_layer);
            }
        } catch (const std::exception &e) {
            std::cerr << e.what() << '\n';
            pkt_info.clear();
        }
        return pkt_info;
    }

    bool is_eof() const { return eof; }

    void get_ipv4_info(Packet &pkt_info, const pcpp::IPv4Layer *ip_layer) {
        pkt_info.set_src_ip(ip_layer->getSrcIPAddress().toString());
        pkt_info.set_dst_ip(ip_layer->getDstIPAddress().toString());
        pkt_info.set_header_bytes(ip_layer->getHeaderLen());
        pkt_info.set_ttl(ip_layer->getIPv4Header()->timeToLive);
    }

    void get_ipv6_info(Packet &pkt_info, const pcpp::IPv6Layer *ip_layer) {
        pkt_info.set_src_ip(ip_layer->getSrcIPAddress().toString());
        pkt_info.set_dst_ip(ip_layer->getDstIPAddress().toString());
        pkt_info.set_header_bytes(ip_layer->getHeaderLen());
        pkt_info.set_ttl(ip_layer->getIPv6Header()->hopLimit);
    }

    void set_tcp_info(Packet &pkt_info, const pcpp::TcpLayer *tcp_layer) {
        pkt_info.set_src_port(tcp_layer->getSrcPort());
        pkt_info.set_dst_port(tcp_layer->getDstPort());
        pkt_info.set_protocol(tcp_layer->getProtocol());

        pcpp::tcphdr *tcp_hdr = tcp_layer->getTcpHeader();
        pkt_info.set_flag_fin(tcp_hdr->finFlag == 1);
        pkt_info.set_flag_syn(tcp_hdr->synFlag == 1);
        pkt_info.set_flag_rst(tcp_hdr->rstFlag == 1);
        pkt_info.set_flag_psh(tcp_hdr->pshFlag == 1);
        pkt_info.set_flag_ack(tcp_hdr->ackFlag == 1);
        pkt_info.set_flag_urg(tcp_hdr->urgFlag == 1);
        pkt_info.set_flag_ece(tcp_hdr->eceFlag == 1);
        pkt_info.set_flag_cwr(tcp_hdr->cwrFlag == 1);
        pkt_info.set_tcp_window(pcpp::netToHost16(tcp_hdr->windowSize));
        pkt_info.set_payload_bytes(tcp_layer->getLayerPayloadSize());
    }

    void set_udp_info(Packet &pkt_info, const pcpp::UdpLayer *udp_layer) {
        pkt_info.set_src_port(udp_layer->getSrcPort());
        pkt_info.set_dst_port(udp_layer->getDstPort());
        pkt_info.set_protocol(udp_layer->getProtocol());
        pkt_info.set_payload_bytes(udp_layer->getLayerPayloadSize());
    }
};

#endif  // __PACKET_READER_H__
