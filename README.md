# P2P File Sharing System — Usage & Documentation

## Directory Structure
```
project_root/
│
├── client/
│   ├── client.cpp       # Client implementation
│   └── Makefile         # Build instructions for client
│
├── tracker/
│   ├── tracker.cpp      # Tracker implementation
│   └── Makefile         # Build instructions for tracker
│
├── README.md            # Contains performance analysis and design used
│
└── README.md            # Contains usage and details about metadata
```

## How to Build
### Dependencies
- **POSIX sockets** (Linux environment recommended)
- **OpenSSL** (for SHA-1 hashing)

On Ubuntu/Debian, install dependencies:
```bash
sudo apt-get update
sudo apt-get install g++ make libssl-dev
```

### Compile
From inside each folder:
```bash
# Build client
cd client
make

# Build tracker
cd ../tracker
make
```

---

## How to Run

### 1. Prepare Tracker Info File
The tracker info file (`tracker_info.txt`) must contain tracker addresses:
```
<IP1> <PORT1>
<IP2> <PORT2>
```
Example:
```
127.0.0.1 5000
127.0.0.1 5001
```

### 2. Run Trackers
Start first tracker:
```bash
./tracker tracker_info.txt 1
```

Start second tracker:
```bash
./tracker tracker_info.txt 2
```

### 3. Run Client
```bash
./client <SELF_IP:PORT> tracker_info.txt
```
Example:
```bash
./client 127.0.0.1:6000 tracker_info.txt
```

### 4. Client Commands (Interactive)
- `create_user <username> <password>`
- `login <username> <password>`
- `create_group <gid>`
- `join_group <gid>`
- `leave_group <gid>`
- `list_groups`
- `list_requests <gid>`
- `accept_request <gid> <username>`
- `upload_file <gid> <path>`
- `list_files <gid>`
- `download_file <gid> <fname> <dest>`
- `show_downloads`
- `stop_share <gid> <fname>`
- `logout`

---

## Data Structures Used

### Users
```cpp
map<string, userdetails> login;
```
- **Key**: username (string)
- **Value**: `userdetails` struct:
  - `username, password`
  - `peerserverip, peerserverport`
  - `alive` (login status)
  - `p` (port for identification)

### Groups
```cpp
map<string, group> groups;
```
- **Key**: group ID (string)
- **Value**: `group` object:
  - `grpid`: group ID
  - `grpowner`: owner’s username
  - `grpmem`: list of group members
  - `req`: list of pending join requests
  - `files`: list of shared files in group

### Files
```cpp
map<string, map<string, fileinfo>> group_files;
```
- **Outer Key**: group ID
- **Inner Key**: file name
- **Value**: `fileinfo` struct:
  - `fname`: file name
  - `fowner`: owner/uploader
  - `fsize`: file size in bytes
  - `fhash`: SHA1 hash of full file
  - `phashes`: per-piece hashes
  - `seeders`: map of seeder username → (IP, port)

### Client-side Shared State
- `map<string,string> sharedFiles;` → file name → full path (files this client can serve).
- `map<string,string> downloads;` → download status, key = `gid:fname`.

---

## Logging
- Client logs download event to `cl.log`.

---

## Example Workflow
1. Start **2 trackers** using `tracker_info.txt`.
2. Start **clients** with their `<IP:PORT>` values.
3. Create users and log in.
4. Create a group and accept join requests.
5. Upload a file to group → Tracker records metadata.
6. Another client lists files and downloads from seeders.
7. After completion, client re-registers as seeder.

---

## Notes
- File pieces are **512 KB each**.
- SHA1 ensures **piece-level and file-level integrity**.
- Clients automatically reconnect to **backup tracker** if the primary is down.
- All state updates (users, groups, files) are replicated between trackers.

---
