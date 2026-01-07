#include<iostream>
#include<string>
#include<cstring>
#include<vector>
#include<utility>
#include<sstream>
#include<cstdio>
#include<cstdlib>
#include<cerrno>
#include<arpa/inet.h>
#include<fcntl.h>
#include<netinet/in.h>
#include<sys/socket.h>
#include<unistd.h>
#include<thread>
#include<openssl/sha.h>
#include<mutex>
#include<map>
#include<queue>
#include<condition_variable>
#include<atomic>
#include <sys/types.h>
#include <sys/stat.h>
#include <time.h>

#define POOL_SIZE 4

using namespace std;

string p_sip;
string p_sp;
pair<string, string> tracker1,tracker2;
static bool con=true;

#define PIECE_SIZE 524288
#define BUFFER_SIZE 65536

//auth to relogin when tracker1 fails
static bool gl = false;
static string gu, gp;

// download status
mutex mdown;
map<string,string> downloads; // key = gid:fname, value = status

// shared files for upload
mutex mf;
map<string,string> sharedFiles; // fname -> path

int logFd = -1;
mutex logMutex;
void initLogger() {
    logFd = open("cl.log", O_WRONLY | O_CREAT | O_APPEND, 0666);
    if (logFd < 0) {
        perror("log open");
    }
    if (logFd >= 0) cout << "\n";
}

void logmsg(const string &msg) {
    if (logFd < 0) return;
    lock_guard<mutex> lk(logMutex);

    time_t now = time(nullptr);
    char tbuf[64];
    strftime(tbuf, sizeof(tbuf), "[%F %T] ", localtime(&now));

    string line = string(tbuf) + msg + "\n";
    ssize_t n=write(logFd, line.c_str(), line.size());
    if(n<0){}
}

vector<string> splits(const string &buffer) {
    stringstream ss(buffer);
    vector<string> v; 
    string w; 
    while(ss>>w){
        v.push_back(w);
    }
    return v;
}

string sha1_str(const char *data, size_t len){
    unsigned char hash[SHA_DIGEST_LENGTH];
    SHA1((const unsigned char*)data,len,hash);
    char buf[SHA_DIGEST_LENGTH*2+1];
    for(int i=0;i<SHA_DIGEST_LENGTH;i++){
        sprintf(buf+i*2,"%02x",hash[i]);
    }
    buf[SHA_DIGEST_LENGTH*2]=0;
    return string(buf);
}

string sha1_file(const string &path){
    int fd=open(path.c_str(),O_RDONLY);
    if(fd<0) 
        return "";

    SHA_CTX ctx;
    SHA1_Init(&ctx);
    char buf[PIECE_SIZE];
    while(true){
        ssize_t n=read(fd,buf,sizeof(buf));
        if(n<=0) 
            break;
        SHA1_Update(&ctx,buf,n);
    }
    close(fd);

    unsigned char hash[SHA_DIGEST_LENGTH];
    SHA1_Final(hash,&ctx);
    char out[SHA_DIGEST_LENGTH*2+1];
    for(int i=0;i<SHA_DIGEST_LENGTH;i++)
        sprintf(out+i*2,"%02x",hash[i]);
    out[SHA_DIGEST_LENGTH*2]=0;
    return string(out);
}



static int connect_tracker(const pair<string,string> &tr) {
    if(tr.first.empty() || tr.second.empty()){
        return -1;
    }
    if(con){
        cout<<"checking trackers availability...\nTrying to connect tracker at"<<tr.first<<":"<<tr.second<<"\n";
    }
    int sock=socket(AF_INET,SOCK_STREAM,0);
    if(sock<0){
        return -1;
    }
    sockaddr_in sa{};
    sa.sin_family=AF_INET;
    sa.sin_port=htons((uint16_t)stoi(tr.second));

    if(inet_pton(AF_INET,tr.first.c_str(),&sa.sin_addr)<=0){
        close(sock);
        return -1;
    }
    if(connect(sock,(sockaddr *)&sa,sizeof(sa))<0){
        close(sock);
        return -1;
    }
    if(con){
        cout<<"Connected to tracker "<<tr.first<<":"<<tr.second<<"\n";
    }
    return sock;
}

static int connect_backup(){
    int s=connect_tracker(tracker1);
    if(s>=0){
        return s;
    }
    return connect_tracker(tracker2);
}

static bool send_recv(int &sock,const string &sendStr,string &replyOut){
    if(sock<0){
        sock=connect_backup();
    }
    if(sock<0){
        return false;
    }
    string sendWithNewline = sendStr;
    if(sendWithNewline.back() != '\n')
        sendWithNewline.push_back('\n');
    if(send(sock,sendWithNewline.c_str(),(int)sendWithNewline.size(),0)<0){
        close(sock);
        sock=-1;
        sock=connect_backup();
        if(sock<0){
            return false;
        }
        if(send(sock,sendWithNewline.c_str(),(int)sendWithNewline.size(),0)<0){
            close(sock);
            sock=-1;
            return false;
        }
    }
    replyOut.clear();
    char buf[BUFFER_SIZE];
    
    while(true) {
        int n=recv(sock,buf,BUFFER_SIZE,0);
        if(n<=0){
            close(sock);
            sock=-1;
            sock=connect_backup();
            if(sock<0){
                return false;
            }
            if(send(sock,sendWithNewline.c_str(),(int)sendWithNewline.size(),0)<0){
                close(sock);
                sock=-1;
                return false;
            }
            n=recv(sock,buf,BUFFER_SIZE,0);
            if(n<=0){
                return false;
            }
        }
        replyOut.append(buf, n);

        if(replyOut.find('\n') != string::npos) {
            break;
        }
    }
    
    if(!replyOut.empty() && replyOut.back() == '\n') {
        replyOut.pop_back();
    }
    
    return true;
}
static bool autologin(int &sock,const string &payload,string &reply){
    if(!send_recv(sock,payload,reply)){
        return false;
    }
    if(reply.find("please login first")!=string::npos || reply.find("no active session")!=string::npos){
        if(!gl){
            return true;
        }
        string relog=string("login ")+gu+" "+gp+" "+p_sip+" "+p_sp;
        string r2;
        if(!send_recv(sock,relog,r2)){
            return false;
        }
        return send_recv(sock,payload,reply);
    }
    return true;
}

void peer_handler(int csock){
    char buf[BUFFER_SIZE];
    int n=recv(csock,buf,sizeof(buf),0);
    if(n<=0){
        close(csock);
        return; 
    }
    string req(buf,n);
    auto sp=splits(req);
    if(sp.size()<3){
        close(csock);
        return; 
    }

    if(sp[0]=="GETPIECE"){  
        string fname=sp[1];
        int index=stoi(sp[2]);

        lock_guard<mutex> lk(mf);
        if(sharedFiles.find(fname)==sharedFiles.end()){
            close(csock); 
            return;
        }
        string path=sharedFiles[fname];

        int fd=open(path.c_str(),O_RDONLY);
        if(fd<0){
            close(csock); 
            return; 
        }

        lseek(fd,(off_t)index*PIECE_SIZE,SEEK_SET);
        char pbuf[PIECE_SIZE];
        int r=read(fd,pbuf,PIECE_SIZE);
        if(r>0) 
            send(csock,pbuf,r,0);

        close(fd);
    }
    close(csock);
}

void peer_server(){
    int sock=socket(AF_INET,SOCK_STREAM,0);
    int opt=1;
    setsockopt(sock,SOL_SOCKET,SO_REUSEADDR,&opt,sizeof(opt));
    sockaddr_in sa{};
    sa.sin_family=AF_INET;
    sa.sin_port=htons(stoi(p_sp));
    sa.sin_addr.s_addr=inet_addr(p_sip.c_str());
    if(bind(sock,(sockaddr*)&sa,sizeof(sa))<0){ 
        perror("peer bind"); 
        return;
    }
    listen(sock,100);
    while(true){
        sockaddr_in cli; 
        socklen_t cl=sizeof(cli);
        int cs=accept(sock,(sockaddr*)&cli,&cl);
        if(cs<0) 
            continue;
        thread(peer_handler,cs).detach();
    }
}


void create_user_cmd(int &sock,const vector<string> &inp) {
    string cmd=inp[0]+" "+inp[1]+" "+inp[2]+"\n";
    string reply;
    if(!send_recv(sock,cmd,reply)){
        cout<<"tracker not reachable\n";
        return;
    }
    cout<<"Tracker: "<<reply<<"\n";
}

bool login_cmd(int &sock,const vector<string> &in){
    string cmd=in[0]+" "+in[1]+" "+in[2]+" "+p_sip+" "+p_sp;
    string reply;
    if(!send_recv(sock,cmd,reply)){ 
        cout<<"tracker not reachable\n";
        return false; 
    }
    cout<<"Tracker: "<<reply<<"\n";
    bool ok=reply.find("successfull")!=string::npos || reply.find("already logged")!=string::npos;
    if(ok){
        gl=true;
        gu=in[1];
        gp=in[2];
    }
    return ok;
}

bool logout_cmd(int &sock,const vector<string> &in){
    string cmd=in[0];
    string reply;
    if(!send_recv(sock,cmd,reply)){
        cout<<"tracker not reachable\n";
        return false;
    }
    cout<<"Tracker: "<<reply<<"\n";
    return reply.find("successfull")!=string::npos;
}

void upload_file_cmd(int &sock,const vector<string> &in){
    if(in.size()!=3){ 
        cout<<"use: upload_file <gid> <path>\n"; 
        return; 
    }

    string gid=in[1];
    string path=in[2];
    int fd=open(path.c_str(),O_RDONLY);
    if(fd<0){
        perror("open");
        cout<<"file not found\n"; 
        return; 
    }

    off_t size=lseek(fd,0,SEEK_END);
    lseek(fd,0,SEEK_SET);
    int pieces=(size+PIECE_SIZE-1)/PIECE_SIZE;
    vector<string> ph;

    for(int i=0;i<pieces;i++){
        char buf[PIECE_SIZE];
        ssize_t n=read(fd,buf,PIECE_SIZE);
        if(n<=0) 
            break;
        ph.push_back(sha1_str(buf,n));
    }
    close(fd);

    string fh=sha1_file(path);
    string fname = path.substr(path.find_last_of("/\\") == string::npos ? 0 : path.find_last_of("/\\") + 1);

    string cmd="upload_file "+gid+" "+fname+" "+to_string(size)+" "+fh+" "+to_string(pieces)+" ";
    for(auto &h:ph) cmd+=h+" ";
    cmd+=gu+" "+p_sip+" "+p_sp;

    string reply;
    if(!autologin(sock,cmd,reply)){
        cout<<"tracker down\n"; 
        return;
    }
    cout<<"Tracker: "<<reply<<"\n";

    lock_guard<mutex> lk(mf);
    sharedFiles[fname]=path;
}

void list_files_cmd(int &sock,const vector<string> &in){
    if(in.size()!=2){
        cout<<"use: list_files <gid>\n"; 
        return; 
    }
    string reply;
    if(!autologin(sock,in[0]+" "+in[1],reply)){
        cout<<"tracker down\n"; 
        return; 
    }
    cout<<"Tracker: "<<reply<<"\n";
}

void download_file_cmd(int &sock,const vector<string> &in){
    if(in.size()!=4){
        cout<<"use: download_file <gid> <fname> <dest>\n"; 
        return;
    }
    string gid=in[1];
    string fname=in[2];
    string dest=in[3];

    string reply;
    if(!autologin(sock,in[0]+" "+gid+" "+fname,reply)){
        cout<<"tracker down\n";
        return;
    }
    if(reply.rfind("OK",0)!=0){
        cout<<"Tracker: "<<reply<<"\n"; 
        return; 
    }

    auto sp=splits(reply);
    size_t size=stoull(sp[1]);
    string fh=sp[2];
    int pieces=stoi(sp[3]);
    vector<string> ph(sp.begin()+4,sp.begin()+4+pieces);

    int si=4+pieces+1;
    vector<tuple<string,string,string>> seed;
    for(int i=si;i+2<(int)sp.size();i+=3)
        seed.emplace_back(sp[i],sp[i+1],sp[i+2]);

    if(seed.empty()){
        cout<<"No seeders available for this file\n";
        return;
    }

    int fd=open(dest.c_str(),O_CREAT|O_RDWR,0666);
    if(fd<0){ 
        perror("open dest"); 
        return; 
    }
    if(ftruncate(fd,(off_t)size)<0){
        perror("ftruncate");
        close(fd);
        return;
    }
    close(fd);

    string key=gid+":"+fname;
    {
        lock_guard<mutex> lk(mdown);
        downloads[key]="[D] "+gid+" "+fname+" 0/"+to_string(pieces);
    }

    logmsg("Download started for file " + fname + " (" + to_string(pieces) + " pieces)");


    thread([=]() mutable {
        int fd2=open(dest.c_str(),O_RDWR);
        if(fd2<0){
            perror("open destination");
            logmsg("Failed to open destination file " + dest);
            lock_guard<mutex> lk(mdown);
            downloads[key] = "[E] " + gid + " " + fname + " cannot open dest";
            return;
        }
        queue<int> tasks;
        for(int i=0;i<pieces;i++)
            tasks.push(i);

        mutex qa;
        atomic<int> piecesdone(0);
        static atomic<int> seeder_index(0);
        auto worker=[&](){
            while(true){
                int ind=-1;
                {
                    unique_lock<mutex>lk(qa);
                    if(tasks.empty())
                        return;
                    ind=tasks.front();
                    tasks.pop();
                }
                bool got=false;

                size_t ssize = PIECE_SIZE;
                if ((size_t)(ind + 1) * PIECE_SIZE > size) {
                    ssize = size - (size_t)ind * PIECE_SIZE;  // last piece smaller
                }

                int start = seeder_index++ % seed.size();
                for(int j=0;j<(int)seed.size();j++){
                    auto &s=seed[(start+j)%seed.size()];
                    string seeder_ip=get<1>(s), seeder_port=get<2>(s);

                    logmsg("Trying seeder " + seeder_ip + ":" + seeder_port + 
                           " for piece " + to_string(ind));
                    int ts=socket(AF_INET,SOCK_STREAM,0);
                    if(ts<0)
                        continue;
                    sockaddr_in sa{};
                    sa.sin_family=AF_INET;
                    sa.sin_port=htons(stoi(get<2>(s)));
                    inet_pton(AF_INET,get<1>(s).c_str(),&sa.sin_addr);

                    if(connect(ts,(sockaddr*)&sa,sizeof(sa))<0){
                        close(ts);
                        continue;
                    }
                    string rq="GETPIECE "+fname+" "+to_string(ind);
                    ssize_t sn=send(ts,rq.c_str(),(int)rq.size(),0);
                    if(sn<0){
                        close(ts);
                        continue;
                    }
                    ssize_t tot=0;
                    char buff[PIECE_SIZE];
                    while(tot<(ssize_t)ssize){
                        ssize_t n=recv(ts,buff+tot,ssize-tot,0);
                        if(n<=0) {
                            tot=-1;
                            break;
                        }
                        tot+=n;
                    }
                    close(ts);
                    if(tot!=(ssize_t)ssize){
                        logmsg("Seeder " + seeder_ip + ":" + seeder_port + 
                               " failed to send full piece " + to_string(ind));
                        continue;
                    }
                    string sh=sha1_str(buff,ssize);
                    if(sh!=ph[ind]){
                        logmsg("Hash mismatch for piece " + to_string(ind) + " from " + seeder_ip);
                        continue;
                    }
                    ssize_t w=pwrite(fd2,buff,ssize,(off_t)ind*PIECE_SIZE);
                    if(w!=(ssize_t)ssize){
                        logmsg("Write error for piece " + to_string(ind));
                        continue;
                    }
                    logmsg("Piece " + to_string(ind) + " downloaded successfully");
                    got=true;
                    break;
                }
                if(got){
                    int completed=++piecesdone;
                    lock_guard<mutex> lk(mdown);
                    downloads[key]="[D] "+gid+" "+fname+" "+to_string(completed)+"/"+to_string(pieces);
                }
                else{
                    logmsg("All seeders failed for piece " + to_string(ind));
                    lock_guard<mutex> lk(mdown);
                    downloads[key]="[E] "+gid+" "+fname+" "+to_string(ind)+" failed";
                }
            }
        };
        vector<thread>pool;
        for(int i=0;i<POOL_SIZE;i++){
            pool.emplace_back(worker);
        }
        for(auto &t:pool){
            t.join();
        }
        close(fd2);
        
        if(sha1_file(dest)==fh){
            logmsg("File download completed and verified successfully: " + fname);
            cout<<"File downloaded successfully\n";
            lock_guard<mutex>lk2(mdown);
            downloads[key]="[C] "+gid+" "+fname;

            {
                lock_guard<mutex>lk3(mf);
                sharedFiles[fname]=dest;
            }

            string cmd="upload_file "+gid+" "+fname+" "+to_string(size)+" "+fh+" "+to_string(pieces)+" ";
            for(auto &h:ph) 
                cmd+=h+" ";
            cmd+=gu+" "+p_sip+" "+p_sp;

            string reply2;
            int sock2=-1;
            if(!autologin(sock2,cmd,reply2)){

                logmsg("[WARNING] Could not notify tracker that client is now a seeder");
                cerr<<"[WARNING] couldnot notify tracker that client is now a seeder\n";
            }
            else{
                logmsg("Informed tracker: now client is also seeder for file " + fname);
            }
        }
        else{
            logmsg("Final file hash mismatch for " + fname);
            lock_guard<mutex>lk2(mdown);
            downloads[key]="[E] "+gid+" "+fname+" final hash mismatch";
        }

    }).detach();

    cout<<"Download started in background for "<<fname<<"\n";

}

void show_downloads_cmd(){
    lock_guard<mutex> lk(mdown);
    for(auto &d:downloads) 
        cout<<d.second<<"\n";
}

void stop_share_cmd(int &sock,const vector<string> &in){
    if(in.size()!=3){
        cout<<"use: stop_share <gid> <fname>\n"; 
        return;
    }
    string reply;
    if(!autologin(sock,in[0]+" "+in[1]+" "+in[2],reply)){
        cout<<"tracker down\n"; 
        return; 
    }
    cout<<"Tracker: "<<reply<<"\n";

    lock_guard<mutex> lk(mf);
    sharedFiles.erase(in[2]);
}


void cmmd(int &sock){
    bool userLogin=false;
    string userName;
    while(true){
        cout<<"$> ";
        string line;
        if(!getline(cin,line)){
            break;
        }
        auto in=splits(line);
        if(in.empty()){
            continue;
        }
        string cmd=in[0];
        if(cmd=="create_user"){
            if(userLogin){
                cout<<"Logout to create another user\n"; 
                continue;
            }
            if(in.size()!=3){
                cout<<"Use this: create_user <user> <pass>\n"; 
                continue;
            }
            create_user_cmd(sock,in);
            continue;
        }
        if(cmd!="create_user"&& cmd!="login" && !userLogin) {
            cout<<"User not logged in\n";
            continue;
        }
        if(cmd=="login"){
            if(userLogin){ 
                cout<<"user already logged in\n";
                continue; 
            }
            if(in.size()!=3){
                cout<<"Use this: login <user> <password>\n"; 
                continue; 
            }
            if(login_cmd(sock,in)){
                userName=in[1];
                userLogin=true;
            }
            continue;
        }
        if(cmd=="logout"){
            if(in.size()!=1){
                cout<<"Use this: logout\n";
                continue;
            }
            if(logout_cmd(sock,in)){
                userLogin=false;
                gl=false;
                gu.clear();
                gp.clear();
            }
            continue;
        }
        if(cmd=="create_group"||cmd=="join_group"||cmd == "leave_group"||cmd=="list_requests"||cmd=="accept_request"||cmd=="list_groups"){
            string reply;
            if(!autologin(sock,line,reply)){
                cout<<"tracker is not reachable\n";
            }
            else{
                cout<<"Tracker: "<<reply<<"\n";
            }
            continue;
        }
        if(cmd=="upload_file"){
            if(in.size()!=3){
                cout<<"use: upload_file <gid> <filepath>\n"; continue;
            }
            upload_file_cmd(sock,in); 
            continue;
        }
        if(cmd=="list_files"){
            if(in.size()!=2){
                cout<<"use: list_files <gid>\n"; continue;
            }
            string reply;
            if(!autologin(sock,line,reply)) cout<<"tracker down\n";
            else cout<<"Tracker: "<<reply<<"\n";
            continue;
        }
        if(cmd=="download_file"){
            if(in.size()!=4){
                cout<<"use: download_file <gid> <fname> <dest>\n"; continue;
            }
            download_file_cmd(sock,in);
            continue;
        }
        if(cmd=="show_downloads"){
            lock_guard<mutex> lk(mdown);
            if(downloads.size()==0){
                cout<<"No files\n"; continue;
            }
            for(auto &kv:downloads){
                cout<<kv.second<<"\n";
            }
            continue;
        }
        if(cmd=="stop_share"){
            if(in.size()!=3){
                cout<<"use: stop_share <gid> <fname>\n"; continue;
            }
            stop_share_cmd(sock,in);
            continue;
        }
        string reply;
        if (!autologin(sock,line,reply)){
            cout<<"tracker is not reachable\n";
        }
        else{
            cout<<"Tracker: "<<reply<<"\n";
        }
    }
}

void tnpdetails(char const *argv[]) {
    string self(argv[1]);
    size_t c=self.find(':');
    if(c!=string::npos){
        p_sip=self.substr(0,c);
        p_sp=self.substr(c+1);
    }
    int fd=open(argv[2],O_RDONLY);
    if(fd<0){
        perror("not able to open tracker details file");
        exit(1);
    }
    char buff[4096];
    ssize_t n=read(fd,buff,sizeof(buff)-1);
    if(n<0){
        perror("reading error from tracker file");
        close(fd);
        exit(1);
    }
    buff[n]='\0';
    close(fd);
    int ln=0;
    char ip[256],port[256];
    char* spr;
    char* lpr=strtok_r(buff,"\n",&spr);
    while(lpr && ln<2){
        if(sscanf(lpr,"%255s %255s",ip,port)==2){
            if(ln==0){
                tracker1={ip,port};
            }
            else{
                tracker2={ip,port};
            }
            ln++;
        }
        lpr=strtok_r(NULL,"\n",&spr);
    }

}

int main(int argc, char const *argv[]) {
    if(argc<3) {
        cerr<<"use this: ./client <IP:PORT> <tracker_info.txt>\n";
        return 1;
    }
    initLogger();
    
    cout<<"\n";
    tnpdetails(argv);
    thread(peer_server).detach();
    int s=connect_backup();
    con=false;
    if(s>=0){
        close(s);
    }
    int sock=-1;
    cmmd(sock);
    if(sock>=0){
        close(sock);
    }
    return 0;
}