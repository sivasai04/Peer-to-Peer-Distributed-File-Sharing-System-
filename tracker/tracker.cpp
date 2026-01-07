#include<iostream>
#include<cstdio>
#include<string>
#include<cstring>
#include<vector>
#include<map>
#include<utility>
#include<sstream>
#include<algorithm>
#include<sys/socket.h>
#include<thread>
#include<arpa/inet.h>
#include<errno.h>
#include<mutex>
#include<unistd.h>
#include<fcntl.h>
#include<chrono>
#include<netinet/in.h>
#include<cstdlib>
#include<atomic>
#include<thread>
using namespace std;

#define BUFFER_SIZE 65536

static atomic<bool> trackerRunning(true);

// tracker config
string tracker_ip, tracker_port;
string p_tracker_ip, p_tracker_port;
int tracker_no; // 1 or 2

// locks
mutex muser,mgrp,mfile;

vector<string> splits(string s) {
    vector<string> fs;
    string word;
    stringstream ss(s);
    while(ss>>word){
        fs.push_back(word);
    }
    return fs;
}

struct userdetails {
public:
    string username,password,peerserverip,peerserverport;
    bool alive;
    int p;
    userdetails(){}
    userdetails(string n,string pw,bool a){
        username=n;
        password=pw;
        alive=a;
    }
    userdetails(string n,string pw,bool a,int port){
        username=n;
        password=pw;
        alive=a;
        p=port;
    }
    void update(bool status,int port,string ip,string sp){
        alive=status;
        p=port;
        peerserverip=ip;
        peerserverport=sp;
    }
};

map<string,userdetails> login;

class group {
public:
    string grpid,grpowner;
    vector<string> grpmem,req,files;
    group(){}
    group(string gid,string p){
        grpid=gid;
        grpowner=p;
        grpmem.push_back(p);
    }
    group(string gid,string p,vector<string> mem,vector<string> f,vector<string> r) {
        grpid=gid;
        grpowner=p;
        grpmem=mem;
        req=r;
        files=f;
    }
};

map<string,group> groups;

struct fileinfo{
public:
    string fname;
    string fowner;
    size_t fsize;
    vector<string>phashes;
    string fhash;
    map<string,pair<string,string>> seeders; // uid->(pip,pport)
};

map<string,map<string,fileinfo>> group_files; //grpid->fname->finfo

//network replication
static void sync_peer_apply(const string &payload){
    // no tracker configured to sync
    if(p_tracker_ip.empty()||p_tracker_port.empty()){
        return;
    }
    int sock=socket(AF_INET,SOCK_STREAM,0);
    if(sock<0){
        return;
    }
    struct sockaddr_in sa{};
    sa.sin_family=AF_INET;
    sa.sin_port=htons((uint16_t)stoi(p_tracker_port));
    if(inet_pton(AF_INET,p_tracker_ip.c_str(),&sa.sin_addr)<=0){
        close(sock);
        return;
    }
    if(connect(sock,(struct sockaddr *)&sa,sizeof(sa))<0){
        close(sock);
        return;
    }
    string wire=string("SREMOTE ")+payload+"\n";
    send(sock,wire.c_str(),(int)wire.size(),0);
    close(sock);
}

void reply(int socketfd,string mssg) {
    mssg.push_back('\n');
    if(send(socketfd,mssg.c_str(),(int)mssg.size(),0)<0){
        cout<<"Unable to send reply to client"<<"\n";
        return;
    }
}

//commands
void create_user(vector<string> ip,int socketfd,int cport) {
    string name=ip[1];
    string pass=ip[2];
    string replytrack="";
    {
        lock_guard<mutex>lk(muser);
        if(login.find(name)==login.end()){
            login[name]=userdetails(name,pass,false,cport);
            replytrack="user created successfully";
            reply(socketfd,replytrack);
            sync_peer_apply("create_user "+name+" "+pass);
            return;
        }
        else{
            replytrack="user already exists";
            reply(socketfd,replytrack);
            return;
        }
    }
}

bool loginuser(vector<string> ip,int socketfd,int cport) {
    string name=ip[1];
    string pass=ip[2];
    string psip=ip[3];
    string psp=ip[4];
    string replytrack="";
    {
        lock_guard<mutex>lk(muser);
        if(login.find(name)==login.end()){
            replytrack="Login failed";
            reply(socketfd,replytrack);
            return false;
        }
        else if(login[name].password!=pass){
            replytrack="Invalid credentials";
            reply(socketfd, replytrack);
            return false;
        }
        else{
            login[name].update(true,cport,psip,psp);
            replytrack="user login successfull";
            reply(socketfd,replytrack);
            sync_peer_apply("loginuser "+name+" "+pass+" "+psip+" "+psp);
            return true;
        }
    }
    
}

void create_group(vector<string> ip,int socketfd,string user) {
    string gid=ip[1];
    string replytrack="";
    {
        lock_guard<mutex>lk(mgrp);
        if(groups.find(gid)!=groups.end()){
            replytrack="group already exists";
            reply(socketfd,replytrack);
            return;
        }
        groups[gid]=group(gid,user);
    }
    replytrack="group created successfully";
    reply(socketfd,replytrack);
    sync_peer_apply("create_group "+gid+" "+user);
}

void join_group(vector<string> ip,int socketfd,string user) {
    string gid=ip[1];
    string replytrack="";
    {
        lock_guard<mutex>lk(mgrp);
        if(groups.find(gid)==groups.end()) {
            replytrack="group doesnt exist";
            reply(socketfd,replytrack);
            return;
        }
        for(auto &m:groups[gid].grpmem) {
            if(m==user) {
                replytrack="user is already present in the group";
                reply(socketfd,replytrack);
                return;
            }
        }
        if(find(groups[gid].req.begin(),groups[gid].req.end(),user) == groups[gid].req.end())
            groups[gid].req.push_back(user);
    }

    replytrack="join request to the group is sent";
    reply(socketfd,replytrack);
    sync_peer_apply("join_group "+gid+" "+user);
}

void leave_group(vector<string> ip,int socketfd,string user) {
    string gid=ip[1];
    string replytrack="";
    {
        lock_guard<mutex>lk(mgrp);
        if(groups.find(gid)==groups.end()){
            replytrack="group doesnt exist";
            reply(socketfd,replytrack);
            return;
        }
        auto &grp=groups[gid];
        auto it=find(grp.grpmem.begin(),grp.grpmem.end(),user);
        if(it==grp.grpmem.end()){
            replytrack="user is not a member of the group";
            reply(socketfd,replytrack);
            return;
        }
        grp.grpmem.erase(it);
        if(grp.grpowner==user){
            if(!grp.grpmem.empty()){
                grp.grpowner=grp.grpmem.front();
            }
            else{
                groups.erase(gid);
                reply(socketfd,"User is removed and no member exists in the group, so deleting the group");
                sync_peer_apply("leave_group "+gid+" "+user);
                return;
            }
        }
    }
    // remove users files from seeders
    {
        lock_guard<mutex> lk(mfile);
        auto g_it=group_files.find(gid);
        if(g_it!=group_files.end()){
            auto &files=g_it->second;
            vector<string> er;
            for(auto &f:files){
                f.second.seeders.erase(user);
                if(f.second.seeders.empty()){
                    er.push_back(f.first);
                }
            }
            for(auto &fname:er){
                files.erase(fname);
            }
            if(files.empty()){
                group_files.erase(g_it);
            }
        }
    }

    reply(socketfd,"user removed from the group (file is removed if no seeder)");
    sync_peer_apply("leave_group "+gid+" "+user);
}

void list_groups(int socketfd) {
    string replytrack="";
    {
        lock_guard<mutex>lk(mgrp);
        if(groups.empty()){
            reply(socketfd,"no groups");
            return;
        }
        for (auto &g:groups) {
            replytrack+=g.first+" ";
        }
    }
    if(!replytrack.empty()){
        replytrack.pop_back();
    }
    reply(socketfd, replytrack);
}

void list_requests(vector<string> ip,int socketfd,string user) {
    string gid=ip[1];
    string replytrack="";
    {
        lock_guard<mutex>lk(mgrp);
        if(groups.find(gid)==groups.end()){
            replytrack="group doesnt exist";
            reply(socketfd,replytrack);
            return;
        }
        auto &grp=groups[gid];
        if(grp.grpowner!=user){
            replytrack="you are not the owner of the group";
            reply(socketfd,replytrack);
            return;
        }
        if(grp.req.empty()){
            replytrack="no pending requests";
            reply(socketfd,replytrack);
            return;
        }
        for(auto &r:grp.req) {
            replytrack+=r+" ";
        }
    }
    if(!replytrack.empty()){
        replytrack.pop_back();
    }
    reply(socketfd, replytrack);
}

void accept_request(vector<string> ip,int socketfd,string user) {
    string gid=ip[1];
    string aid=ip[2];
    string replytrack="";
    {
        lock_guard<mutex>lk(mgrp);
        if(groups.find(gid)==groups.end()){
            replytrack="group doesnt exist";
            reply(socketfd,replytrack);
            return;
        }
        auto &grp=groups[gid];
        if(grp.grpowner!=user){
            replytrack="you are not the owner of the group";
            reply(socketfd,replytrack);
            return;
        }
        auto it=find(grp.req.begin(),grp.req.end(),aid);
        if(it==grp.req.end()){
            replytrack="not present in the requests";
            reply(socketfd,replytrack);
            return;
        }
        grp.req.erase(it);
        if(find(grp.grpmem.begin(),grp.grpmem.end(),aid)==grp.grpmem.end()){
            grp.grpmem.push_back(aid);
        }
    }
    reply(socketfd,"user added to group");
    sync_peer_apply("accept_request "+gid+" "+aid+" "+user);
}

void logout(int socketfd,string user){
    lock_guard<mutex>lk(muser);
    auto it=login.find(user);
    if(it==login.end()) {
        reply(socketfd,"invalid user");
        return;
    }
    auto &ud=it->second;
    ud.alive=false;
    ud.peerserverip.clear();
    ud.peerserverport.clear();
    reply(socketfd,"logout successfull");
}

//upload_file gid fname fsize fhash pcount phash1 phashn uid pip pport
void upload_file(vector<string>ip,int socketfd, string user){
    if(ip.size()<8){
        reply(socketfd,"Invalid command");
        return;
    }
    string gid=ip[1];
    string fname=ip[2];
    size_t fsize=stoull(ip[3]);
    string fhash=ip[4];
    int piecescnt=stoi(ip[5]);

    if(ip.size()<6+piecescnt+3){
        reply(socketfd,"wrong metada");
        return;
    }

    vector<string> piecehashes;
    for(int i=0;i<piecescnt;i++){
        piecehashes.push_back(ip[6+i]);
    }
    string uid=ip[6+piecescnt];
    string peerip=ip[7+piecescnt];
    string peerport=ip[8+piecescnt];

    {
        lock_guard<mutex> lk(mgrp);
        if(groups.find(gid)==groups.end()){
            reply(socketfd,"Group doesnt exist");
            return;
        }

        auto &g=groups[gid];
        if(find(g.grpmem.begin(), g.grpmem.end(), uid) == g.grpmem.end()) {
            reply(socketfd,"not a member of this group");
            return;
        }
    }

    {
        lock_guard<mutex> lk(mfile);
        auto &f=group_files[gid];
        if(f.find(fname)==f.end()){
            f[fname]=fileinfo{fname,uid,fsize,piecehashes,fhash,{}};
        }
        f[fname].seeders[uid]={peerip,peerport};
    }
    reply(socketfd,"file uploaded!");
    
    string msg="upload_file "+gid+" "+fname+" "+to_string(fsize)+" "+fhash+" "+to_string(piecescnt)+" ";
    for(auto &h:piecehashes)
        msg+=h+" ";
    msg+=uid+" "+peerip+" "+peerport;
    sync_peer_apply(msg);
}

void list_files(vector<string>ip,int socketfd,string user){
    if(ip.size()!=2){
        reply(socketfd,"invalid command");
        return;
    }
    string gid=ip[1];
    string msg="";

    {
        lock_guard<mutex> lk(mgrp);
        if(groups.find(gid)==groups.end()){
            reply(socketfd,"Group doesnt exist");
            return;
        }

        auto &g=groups[gid];
        if(find(g.grpmem.begin(),g.grpmem.end(),user)==g.grpmem.end()) {
            reply(socketfd,"not a member of this group");
            return;
        }
    }

    {
        lock_guard<mutex>lk(mfile);
        auto it=group_files.find(gid);
        if(it==group_files.end() || it->second.empty()){
            reply(socketfd,"No files in the group");
            return;
        }
        for(auto &f:it->second){
            msg+=f.first+" ";
        }
    }
    if(!msg.empty())
        msg.pop_back();
    reply(socketfd,msg);
}

void download_file(vector<string>ip,int socketfd,string user){
    if(ip.size()!=3){
        reply(socketfd,"invalid command");
        return;
    }
    string gid=ip[1];
    string fname=ip[2];
    string out="";
    {
        lock_guard<mutex> lk(mgrp);
        if(groups.find(gid)==groups.end()){
            reply(socketfd,"Group doesnt exist");
            return;
        }

        auto &g=groups[gid];
        if(find(g.grpmem.begin(),g.grpmem.end(),user)==g.grpmem.end()){
            reply(socketfd,"not a member of this group1");
            return;
        }
    }
    {
        lock_guard<mutex> lk(mfile);
        auto g_it=group_files.find(gid);
        if(g_it==group_files.end()){
            reply(socketfd,"No files for this group");
            return;
        }
        auto f_it=g_it->second.find(fname);
        if(f_it==g_it->second.end()){
            reply(socketfd,"File not found in this group");
            return;
        }

        fileinfo &f=f_it->second;
        stringstream ss;
        ss<<"OK "<<f.fsize<<" "<<f.fhash<<" "<<f.phashes.size()<<" ";

        for(auto &h:f.phashes){
            ss<<h<<" ";
        }
        ss<<"SEEDERS ";
        for(auto &s:f.seeders) {
            auto it=login.find(s.first);
            if(it!=login.end() && it->second.alive)
                ss<<s.first<<" "<<s.second.first<<" "<<s.second.second<<" ";
        }
        out=ss.str();
    }

    if(!out.empty() && out.back()==' ') 
        out.pop_back();
    reply(socketfd,out);
}

void stop_share(vector<string>ip,int socketfd,string user){
    if(ip.size()!=3){
        reply(socketfd,"Invalid command");
        return;
    }
    string gid=ip[1];
    string fname=ip[2];
    {
        lock_guard<mutex> lk(mgrp);
        if(groups.find(gid)==groups.end()){
            reply(socketfd,"Group doesnt exist");
            return;
        }

        auto &g=groups[gid];
        if(find(g.grpmem.begin(),g.grpmem.end(),user)==g.grpmem.end()){
            reply(socketfd,"not a member of this group4");
            return;
        }
    }
    {
        lock_guard<mutex> lk(mfile);
        auto g_it=group_files.find(gid);
        if(g_it==group_files.end()){
            reply(socketfd,"No files for this group");
            return;
        }
        auto f_it=g_it->second.find(fname);
        if(f_it==g_it->second.end()){
            reply(socketfd,"File not found in this group");
            return;
        }

        fileinfo &f=f_it->second;
        if(f.seeders.erase(user)>0){
            reply(socketfd,"sharing this file is stopped");
        }
        else{
            reply(socketfd,"you are not sharing this file");
        }
        if(f.seeders.empty()){
            g_it->second.erase(f_it);
        }
    }
    string msg="stop_share "+gid+" "+fname+" "+user;
    sync_peer_apply(msg);
}

//client handler
void connectwithclient(int socketfd,int clientport) {
    string user;
    while(true){
        string data;
        char buff[BUFFER_SIZE];
         while(true) {
            int n=recv(socketfd,buff,sizeof(buff),0);
            if(n<=0) {
                close(socketfd);
                return;
            }
            data.append(buff,n);
            if (data.find('\n')!=string::npos) {
                break;
            }
        }
        if(!data.empty() && (data.back()=='\n' || data.back()=='\r'))
            data.pop_back();

        vector<string> ip=splits(data);
        if(ip.empty()){
            reply(socketfd,"invalid command");
            continue;
        }
        string cmd=ip[0];
        //replication
        if(cmd=="SREMOTE"){
            // SREMOTE create_user <name> <pass>
            if(ip.size()>=2){
                string op=ip[1];
                if(op=="create_user"&&ip.size()==4) {
                    string name=ip[2];
                    string pass=ip[3];
                    lock_guard<mutex>lk(muser);
                    if(login.find(name)==login.end())
                        login[name]=userdetails(name,pass,false,0);
                    reply(socketfd,"OK");
                    close(socketfd);
                    return;
                }
                else if(op=="loginuser" && ip.size()==6) {
                    string name=ip[2];
                    string pass=ip[3];
                    string psip=ip[4];
                    string psp=ip[5];

                    lock_guard<mutex> lk(muser);
                    if(login.find(name)==login.end()){
                        login[name]=userdetails(name,pass,true,0);
                    } else {
                        login[name].password=pass;
                    }
                    login[name].update(true,0,psip,psp);

                    reply(socketfd,"OK");
                    close(socketfd);
                    return;
                }
                else if(op=="create_group"&&ip.size()==4){
                    string gid=ip[2];
                    string owner=ip[3];
                    lock_guard<mutex>lk(mgrp);
                    if(groups.find(gid)==groups.end())
                        groups[gid]=group(gid,owner);
                    reply(socketfd,"OK");
                    close(socketfd);
                    return;
                }
                else if(op=="join_group"&&ip.size()==4){
                    string gid=ip[2];
                    string ux=ip[3];
                    lock_guard<mutex>lk(mgrp);
                    if(groups.find(gid)!=groups.end()){
                        auto &g=groups[gid];
                        if(find(g.grpmem.begin(),g.grpmem.end(),ux)==g.grpmem.end()){
                            if(find(g.req.begin(),g.req.end(),ux)==g.req.end()){
                                g.req.push_back(ux);
                            }
                        }
                    }
                    reply(socketfd,"OK");
                    close(socketfd);
                    return;
                }
                else if(op=="leave_group"&&ip.size()==4) {
                    string gid=ip[2];
                    string ux=ip[3];
                    {
                        lock_guard<mutex>lk(mgrp);
                        auto it=groups.find(gid);
                        if(it!=groups.end()){
                            auto &g=it->second;
                            auto mit=find(g.grpmem.begin(), g.grpmem.end(),ux);
                            if(mit!=g.grpmem.end()) {
                                g.grpmem.erase(mit);
                                if(g.grpowner==ux) {
                                    if(!g.grpmem.empty())
                                        g.grpowner=g.grpmem.front();
                                    else
                                        groups.erase(it);
                                }
                            }
                        }
                    }
                    {
                        lock_guard<mutex> lk(mfile);
                        auto g_it=group_files.find(gid);
                        if(g_it!=group_files.end()){
                            auto &files=g_it->second;
                            vector<string> er;
                            for(auto &f:files){
                                f.second.seeders.erase(ux);
                                if(f.second.seeders.empty()){
                                    er.push_back(f.first);
                                }
                            }
                            for(auto &fname:er){
                                files.erase(fname);
                            }
                            if(files.empty()){
                                group_files.erase(g_it);
                            }
                        }
                    }
                    reply(socketfd,"OK");
                    close(socketfd);
                    return;
                }
                else if(op=="accept_request"&&ip.size()==5){
                    string gid=ip[2];
                    string aid=ip[3];
                    string owner=ip[4];
                    lock_guard<mutex>lk(mgrp);
                    auto it=groups.find(gid);
                    if(it!=groups.end()) {
                        auto &g=it->second;
                        if(g.grpowner==owner) {
                            auto rit=find(g.req.begin(),g.req.end(),aid);
                            if(rit!=g.req.end()){
                                g.req.erase(rit);
                                if(find(g.grpmem.begin(),g.grpmem.end(),aid)==g.grpmem.end())
                                    g.grpmem.push_back(aid);
                            }
                        }
                    }
                    reply(socketfd,"OK");
                    close(socketfd);
                    return;
                }
                else if(op=="upload_file"){
                    string gid=ip[2];
                    string fname=ip[3];
                    size_t fsize=stoull(ip[4]);
                    string fhash=ip[5];
                    int piecescnt=stoi(ip[6]);

                    vector<string> piecehashes;
                    for(int i=0;i<piecescnt;i++){
                        piecehashes.push_back(ip[7+i]);
                    }
                    string uid=ip[7+piecescnt];
                    string peerip=ip[8+piecescnt];
                    string peerport=ip[9+piecescnt];
                    {
                        lock_guard<mutex> lk(mfile);
                        auto &f=group_files[gid];
                        if(f.find(fname)==f.end()){
                            f[fname]=fileinfo{fname,uid,fsize,piecehashes,fhash,{}};
                        }
                        f[fname].seeders[uid]={peerip,peerport};
                    }
                    reply(socketfd,"OK");
                    close(socketfd);
                    return;
                }
                else if(op=="stop_share"&&ip.size()==5){
                    string gid=ip[2];
                    string fname=ip[3];
                    string user=ip[4];
                    {
                        lock_guard<mutex>lk(mfile);
                        auto g_it=group_files.find(gid);
                        if(g_it!=group_files.end()){
                            auto f_it=g_it->second.find(fname);
                            if(f_it!=g_it->second.end()){
                                f_it->second.seeders.erase(user);
                                if(f_it->second.seeders.empty()){
                                    g_it->second.erase(f_it);
                                }
                            }
                        }
                    }
                    reply(socketfd,"OK");
                    close(socketfd);
                    return;
                }
            }
            reply(socketfd,"BAD");
            close(socketfd);
            return;
        }

        if(cmd=="create_user"){
            if(ip.size()!=3){
                reply(socketfd,"Incorrect usage");
                continue;
            }
            create_user(ip,socketfd,clientport);
        }
        else if(cmd=="login"){
            if(ip.size()!=5){
                reply(socketfd,"Incorrect usage");
                continue;
            }
            if(loginuser(ip,socketfd,clientport)){
                user=ip[1];
            }
        }
        else if(cmd=="create_group"){
            if(ip.size()!=2){
                reply(socketfd,"Incorrect usage");
                continue;
            }
            if(user.empty()){
                reply(socketfd,"please login first");
                continue; 
            }
            create_group(ip,socketfd,user);
        }
        else if(cmd=="join_group"){
            if(ip.size()!=2){
                reply(socketfd,"Incorrect usage");
                continue;
            }
            if(user.empty()){
                reply(socketfd,"please login first");
                continue; 
            }
            join_group(ip,socketfd,user);
        }
        else if(cmd=="leave_group"){
            if(ip.size()!=2){
                reply(socketfd,"Incorrect usage");
                continue;
            }
            if(user.empty()){
                reply(socketfd,"please login first");
                continue; 
            }
            leave_group(ip,socketfd,user);
        }
        else if(cmd=="list_groups"){
            if(ip.size()!=1){
                reply(socketfd,"Incorrect usage");
                continue;
            }
            list_groups(socketfd);
        }
        else if(cmd=="list_requests"){
            if(ip.size()!=2){
                reply(socketfd,"Incorrect usage");
                continue;
            }
            if(user.empty()){
                reply(socketfd,"please login first");
                continue; 
            }
            list_requests(ip,socketfd,user);
        }
        else if(cmd=="accept_request"){
            if(ip.size()!=3){
                reply(socketfd,"Incorrect usage");
                continue;
            }
            if(user.empty()){
                reply(socketfd,"please login first");
                continue; 
            }
            accept_request(ip,socketfd,user);
        }
        else if(cmd=="upload_file"){
            if(user.empty()){
                reply(socketfd,"please login first");
                continue; 
            }
            upload_file(ip,socketfd,user);
        }
        else if(cmd=="list_files"){
            if(user.empty()){
                reply(socketfd,"please login first");
                continue; 
            }
            list_files(ip,socketfd,user);
        }
        else if(cmd=="download_file"){
            if(user.empty()){
                reply(socketfd,"please login first");
                continue; 
            }
            download_file(ip,socketfd,user);
        }
        else if(cmd=="stop_share"){
            if(user.empty()){
                reply(socketfd,"please login first");
                continue; 
            }
            stop_share(ip,socketfd,user);
        }
        else if(cmd=="logout"){
            if(ip.size()!=1){
                reply(socketfd,"Incorrect usage");
                continue;
            }
            if(user.empty()){
                reply(socketfd,"No active session");
                continue; 
            }
            logout(socketfd,user);
            user.clear();
        }
        else{
            reply(socketfd,"command not valid");
        }
    }
}

//server thread
void trackerserverthread() {
    int server_fd,n_socket;
    struct sockaddr_in address;
    int opt=1;
    socklen_t addrlen=sizeof(address);

    if((server_fd=socket(AF_INET,SOCK_STREAM,0))<0){
        perror("Socket Failed");
        exit(EXIT_FAILURE);
    }
    if(setsockopt(server_fd,SOL_SOCKET,SO_REUSEADDR | SO_REUSEPORT,&opt,sizeof(opt))){
        perror("setsockopt");
        exit(EXIT_FAILURE);
    }
    address.sin_family=AF_INET;
    address.sin_addr.s_addr=INADDR_ANY;
    uint16_t PORT=stoi(tracker_port);
    address.sin_port=htons(PORT);

    if(bind(server_fd,(struct sockaddr *)&address,sizeof(address))<0){
        perror("Binding Failed");
        exit(EXIT_FAILURE);
    }
    if(listen(server_fd,10000)<0){
        perror("listen");
        exit(EXIT_FAILURE);
    }
    cout<<"Tracker is listening on "<<tracker_ip<<":"<<tracker_port<<"\n";
    while(trackerRunning){
        struct sockaddr_in cliaddr;
        socklen_t clen=sizeof(cliaddr);
        n_socket=accept(server_fd,(struct sockaddr *)&cliaddr,&clen);
        if(!trackerRunning) break; 
        if(n_socket<0) {
            if(errno==EINTR)
                continue;
            perror("accept");
            break;
        }
        int clientport=(int)ntohs(cliaddr.sin_port);
        thread(connectwithclient,n_socket,clientport).detach();
    }
    close(server_fd);
    cout << "Tracker stopped.\n";
    shutdown(server_fd,SHUT_RDWR);
}

void trackerdetails(char const *argv[]) {
    string stn(argv[2]);
    tracker_no=stoi(stn);

    int fd=open(argv[1],O_RDONLY);
    if(fd<0) {
        perror("Could not open tracker details");
        return;
    }
    char buff[4096];
    ssize_t readbytes=read(fd,buff,sizeof(buff)-1);
    if(readbytes<0) {
        perror("Error reading the tracker file");
        close(fd);
        return;
    }
    buff[readbytes]='\0';
    close(fd);

    vector<pair<string, string>> ts;
    char *line=strtok(buff,"\n");
    while(line!=NULL){
        char ip[256],port[256];
        if(sscanf(line,"%255s %255s",ip,port)==2) {
            ts.push_back({ip,port});
        }
        line=strtok(NULL, "\n");
    }
    if(tracker_no==1&&ts.size()>=1) {
        tracker_ip=ts[0].first;
        tracker_port=ts[0].second;
        if(ts.size()>=2){
            p_tracker_ip=ts[1].first;
            p_tracker_port=ts[1].second;
        }
    }
    else if(tracker_no==2&&ts.size()>=2){
        tracker_ip=ts[1].first;
        tracker_port=ts[1].second;
        p_tracker_ip=ts[0].first;
        p_tracker_port=ts[0].second;
    }
    else{
        cerr<<"Tracker information invalid"<<endl;
    }
    cout<<tracker_ip<<" "<<tracker_port<<endl;
}

void tracker_console() {
    string line;
    while(true){
        cout<<"$> ";
        if(!getline(cin,line)) break;
        if(line=="quit") {
            cout<<"Shutting down tracker...\n";
            trackerRunning=false;

            // wake accept() by making a dummy self-connection
            int sock=socket(AF_INET, SOCK_STREAM, 0);
            if(sock>=0) {
                sockaddr_in sa{};
                sa.sin_family=AF_INET;
                sa.sin_port=htons(stoi(tracker_port));
                sa.sin_addr.s_addr=inet_addr(tracker_ip.c_str());
                connect(sock,(sockaddr*)&sa,sizeof(sa));
                close(sock);
            }
            break;
        }
        else {
            cout<<"Unknown command: "<<line<<"\n";
        }
    }
}


int main(int argc,char const *argv[]) {
    if(argc<3){
        cerr<<"use: ./tracker <tracker_info.txt> <tracker_no>\n";
        return 1;
    }
    trackerdetails(argv);
    thread serverThread(trackerserverthread);
    tracker_console();
    serverThread.join();
    return 0;
}