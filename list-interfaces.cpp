#include <iostream>
#include <pcap.h>

int main() {
    char errbuf[PCAP_ERRBUF_SIZE];    // Predefined buffer for error messages
    pcap_if_t *all_devices = nullptr; // Pointer to hold the list of network interfaces

    // First invocation sets all_devices to point to the first interface in a linked list
    if (pcap_findalldevs(&all_devices, errbuf) == -1) { 
        std::cerr << "Error finding devices: " << errbuf << std::endl;
        return 1;
    }

    // Walks the linked list of devices and prints their names
    int count = 0;
    for (pcap_if_t *device = all_devices; device != nullptr; device = device->next) {
        std::cout << ++count << ". " << device->name << "\n";
        if (device->description != nullptr) {
            std::cout << "   Description: " << device->description << "\n";
        } else {
            std::cout << "   Description: No description available\n";
        }
        std::cout << "\n";
    }

    pcap_freealldevs(all_devices); // Free the list of devices
    return 0;
}