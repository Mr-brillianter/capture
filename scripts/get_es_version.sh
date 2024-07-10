curl http://localhost:9200/_nodes?pretty|grep "elasticsearch_version"
# 7.10.2

curl -X GET "localhost:9200/livetest/_count"

curl -X DELETE "localhost:9200/livetest"

curl -X GET "localhost:9200/_cat/indices?v"

tcpreplay --topspeed -i enp7s0 "/home/njust/数据集/数据集调研/pcap/synthetic_attack/dataset/anonymized/full_anonymized/Sunday_2021-05-02_1206_adjusted.pcap"

tcpreplay --mbps=1200 -i enp7s0 --loop 0 "/home/njust/数据集/数据集调研/pcap/synthetic_attack/dataset/anonymized/full_anonymized/Sunday_2021-05-02_1206_adjusted.pcap"

top -b  | grep live_uni_pac_at