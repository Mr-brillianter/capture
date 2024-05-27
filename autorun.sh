cmake -S . -B build
cmake --build build
# ./example-app /home/njust/下载/sessions.pcap
./example-app "$1"


# # 计时
# /usr/bin/time -v ./example-app "$1"