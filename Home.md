
# PROJECT REPORT ON SECURITY ON THE TLS/SSL HANDSHAKE PROTOCOL AND APPLICATION DATA PROTOCOL

**Abstract**

Transport Layer Security (TLS) provides mechanisms to protect sensitive data during electronic dissemination across the Internet. This Project report provides a simple description TLS handshake protocol and an illustration of TLS protocol Simulation while making effective use of the general principles and tools provided in the ECE 628 course. The python programming language and Wireshark software were the major tools used for the simulation.  
## Section A

### 1.0	INTRODUCTION

Transport Layer Security (TLS) is a protocol that provides protected communications over the transport layer. In fact, TLS is defined between the application and transport layers, providing confidentiality and integrity to application data messages before they are encapsulated in the transport layer. TLS secures application data between the client and server hosts and is typically utilized in reliable, connection-oriented environments (i.e over top of TCP).

TLS is composed of two sub-layers:

1) Client protocols – four different protocols:
    1) Handshake protocol – used to establish the secured connection
    2) Change cipher spec protocol – for renegotiating cipher suites
    3) Application data protocol – for passing the upper layer application data to the record layer
    4) Alert protocol – carries any extra warnings/alerts if necessary
2) Record protocol – encapsulates client protocol messages, applying encryption and authentication to application data; runs over top of transport layer

The objective of this project is to simulate the handshake protocol and to perform security analysis into the application data.

### 1.1 TLS HANDSHAKE PROTOCOL

Before discussing our implementation, we will briefly highlight the details behind the TLS handshake protocol.

As mentioned above, TLS secures connections between a client and server. It is assumed that the server has a certificate signed by a CA in order to guarantee its identity to the client. The client optionally has its own CA-signed certificate if requested by the server, however it is not mandatory. We also assume that both parties have their own RSA generated public-private key pairs which are certified by the CA. The main goals behind the handshake are as follows:

1)	Negotiate cipher suites and protocol version
2)	Conduct entity authentication
3)	Derive symmetric keys for encryption and authentication

The steps involved in the TLS handshake:
1)	The TLS client sends a client hello message that lists cryptographic information such as the TLS version and, in the client's order of preference, the CipherSuites supported by the client. The message also contains a random byte string that is used in subsequent computations. The protocol allows for the client hello to include the data compression methods supported by the client.
2)	The TLS server responds with a server hello message that contains the CipherSuite chosen by the server from the list provided by the client, the session ID, and another random byte string. The server also sends its digital certificate. If the server requires a digital certificate for client authentication, the server sends a client certificate request that includes a list of the types of certificates supported and the Distinguished Names of acceptable Certification Authorities (CAs).
3)	The TLS client verifies the server's digital certificate. For more information, see How SSL and TLS provide identification, authentication, confidentiality, and integrity.
4)	The TLS client sends the random byte string that enables both the client and the server to compute the secret key to be used for encrypting subsequent message data. The random byte string itself is encrypted with the server's public key.
5)	If the TLS server sent a client certificate request, the client sends a random byte string encrypted with the client's private key, together with the client's digital certificate, or a no digital certificate alert. This alert is only a warning, but with some implementations the handshake fails if client authentication is mandatory.
6)	The TLS server verifies the client's certificate. For more information, see How SSL and TLS provide identification, authentication, confidentiality, and integrity.
7)	The TLS client sends the server a finished message, which is encrypted with the secret key, indicating that the client part of the handshake is complete.
8)	The TLS server sends the client a finished message, which is encrypted with the secret key, indicating that the server part of the handshake is complete.
9)	For the duration of the TLS session, the server and client can now exchange messages that are symmetrically encrypted with the shared secret key.

### 1.2	SIMULATION
In this project we implement the TLS handshake via Python’s socket and ssl modules. The ssl module invokes an underlying OpenSSL library, providing TLS encryption and authentication to client and server nodes. OpenSSL is an open source toolkit developed specifically to enable the TLS and SSL protocols at nodes running inter-networking applications (https://www.openssl.org). OpenSSL supports all versions of SSL and TLS up to TLS version 1.3. In our implementation we employ TLS v1.2.

We make use of two functionalities from OpenSSL in this project:
1) Generation of certificates and keys required for entity authentication.
2) Support for underlying cipher suites used for key exchange, message authentication, and encryption/decryption in TLS.

OpenSSL gives users the ability to simulate the functionality of a certificate authority (CA), allowing them to self-issue X.509 certificates and private keys for both a client and server node. In order to generate certificates or keys users must first install OpenSSL on their system. The resultant certificates follow the .pem format. The appendix shows the details of our server certificate. (We followed the example listed at https://dst.lbl.gov/~boverhof/openssl_certs.html to generate our certificates.)

OpenSSL supports the full range of cipher suites available in the SSL/TLS protocols.

In this project we use the following two cipher suites:
1) TLS_DHE_RSA_WITH_AES_128_CBC_SHA256 (called DHE-RSA-AES128-SHA256 in OpenSSL)
2) TLS_RSA_WITH_AES_128_CBC_SHA256 (called AES128-SHA256 in OpenSSL)

Cipher suite 1) enables ephemeral Diffie-Hellman key exchange mode between the client and server, whereas suite 2) establishes the key using the RSA key exchange method. The remaining cryptographic features of these two suites are equivalent:
* RSA digital signature for the entity authentication
* symmetric key encryption of application data is conducted in AES CBC mode with 128-bit keys
* message authentication is conducted utilizing keyed HMAC with SHA256 hash functions

As stated above, we implement the TLS v1.2 handshake in Python. The following UML describes the implementation.

In our implementation the server listens on port 50001 for incoming connections. The server, ready to receive connections, calls the accept( ) function to establish secure connections with clients. The client calls the connect( ) function which opens a new socket and initializes the connection with the server, first doing a TCP three-way handshake with the server followed by the TLS handshake.

The definition of the accept( ) function on the server side references the server's certificate (generated via OpenSSL), which is sent to the client during the handshake procedure. It also provides the relevant Diffie-Hellman parameters to be shared with the client if DH ephemeral key exchange is specified. The server supports ciphers 1) and 2) from above, and will select whichever cipher the client specifies in its Client Hello message.

The client program is initialized along with the parameter "DHE" or "RSA" indicating the desired key exchange mode. This is passed into the connect( ) function to be sent to the server via Client Hello during the TLS handshake. Once the handshake is successfully negotiated between the two entities the client sends a single message "test_message" to the server, which will be encrypted in transit. Immediately after sending "test_message" the client closes its connection with the server.

Instead of implementing a Python-based logger to trace the message exchange between client and server we opted to use Wireshark to trace the packets. Wireshark provides a powerful view into the message flow between the entities. Each packet is captured in flight, providing a detailed look into the message type, its corresponding fields, and data. In this way we logged each message in the handshake providing insight into the fundamental structures of the TLS protocol in DHE and RSA key exchange modes. Our presentation from class provides a detailed view of the captured Wireshark trace, however in the appendix of this paper we show a few key messages related to the entity authentication, key exchange, and application data. We also note that the difference in the time taken to complete the handshake in each key exchange method. RSA takes less than 5 ms, whereas Ephemeral Diffie-Hellman takes approximately 500 ms (i.e. 100 times slower than RSA). This was not tested rigorously but it does indicate the added computational overhead required to generate the DHE public values and perform explicit entity authentication.

**A note on the security of our implementation**

We used OpenSSL to generate our server’s private key and certificate as well as the Diffie-Hellman parameters. Our RSA private key is 1024 bits. While this is okay for a proof of concept, it is no longer considered secure by NIST as it provides less than 80 bits of security (https://doi.org/10.6028/NIST.SP.800-57pt1r4). NIST now recommends at least a 2048-bit private key for RSA digital signature, providing 112 bits of security; for key establishment NIST recommends at least 2048-bit keys if RSA is used and a 2048-bit prime if DH is used (https://doi.org/10.6028/NIST.SP.800-57pt3r1). (In our case we use a 4096-bit prime for the DH parameter, which provides enough security.)

### 1.3	SECURITY ANALYSIS ON THE APPLICATION DATA PROTOCOL

The mission of this protocol is to properly encapsulate the data coming from the Application Layer of the network stack, so it can seamlessly be handled by the underlying protocol (TCP) without forcing changes in any of those layers. The format of the messages in this protocol follows the same structure as the previous ones. Application data messages are carried by the record layer and are compressed, and encrypted based on the current connection state before being transmitted. It breaks the data string to fragments. For each fragment, a message authentication code is first generated using the MAC key. The MAC is concatenated with the data. Then the data and MAC will be encrypted by an encryption key with the selected algorithm. The messages are treated as transparent data to the record layer. 
	The sequence of process for encryption and authentication in TLS is different from the Encapsulating Security Payload in IPsec. Instead of encryption-then-authentication, it generates message authentication code over the plaintext data and then encrypts both the data and the MAC tag. This is called authentication-then-encryption. This order has been considered as not generally secure and slow; the verification of MAC only can be done after decryption.
	However, when the encryption algorithm is a block cipher with CBC mode or a stream cipher, such an order will provide the required security. The security strength provided by TLS is differentiated by the cipher suites. On the other hand, TLS can accommodate the different security needs for different applications. 
	The Primary security goal of TLS is to make sure that the server a client application is connecting to is indeed the one it wants to connect. When the client authentication is not conducted, TLS protocol cannot be considered as a trusted communication.
	However, TLS is often used to establish a protected channel for user to enter password. The application data will not be exchanged unless the client enters a right password. The password is protected by the keys generated during the handshake. If the handshake is hijacked, then the server will not be able to get a right password and the application data will not be exchanged.
 
### ATTACKS ON TLS
**SSL Stripping**

Various attacks attempt to remove the use of Secure Socket Layer/Transport Layer Security (SSL/TLS) altogether by modifying unencrypted protocols that request the use of TLS, specifically modifying HTTP traffic and HTML pages as they pass on the wire. These attacks are known collectively as "SSL Stripping" (a form of the more generic "downgrade attack") and were first introduced by Moxie Marlinspike [SSL-Stripping]. In the context of Web traffic, these attacks are only effective if the client initially accesses a Web server using HTTP. A commonly used mitigation is HTTP Strict Transport Security.

**BEAST**

The BEAST attack uses issues with the TLS 1.0 implementation of Cipher Block Chaining (CBC) (that is, the predictable initialization vector) to decrypt parts of a packet, and specifically to decrypt HTTP cookies when HTTP is run over TLS.


**Padding Oracle Attacks**

A consequence of the MAC-then-encrypt design in all current versions of TLS is the existence of padding oracle attacks [Padding-Oracle]. A recent incarnation of these attacks is the Lucky Thirteen attack CBC-Attack], a timing side-channel attack that allows the attacker to decrypt arbitrary ciphertext. The Lucky Thirteen attack can be mitigated by using authenticated encryption like AES-GCM or encrypt-then-MAC instead of the TLS default of MAC-then-encrypt. An even newer variant of the padding oracle attack, one that does not use timing information, is the POODLE attack on SSL 3.0. This attack has no known mitigation.

**Compression Attacks: CRIME, TIME, and BREACH**

The CRIME attack allows an active attacker to decrypt ciphertext (specifically, cookies) when TLS is used with TLS- level compression. The TIME attack and the later BREACH attack both make similar use of HTTP-level compression to decrypt secret data passed in the HTTP response. We note that compression of the HTTP message body is much more prevalent than compression at the TLS level.
 The TIME attack can be mitigated by disabling TLS compression. There is not yet any mitigations of the TLS protocol level to the BREACH attack, and so application-level mitigations are needed. For example, implementations of HTTP that use Cross-Site Request Forgery (CSRF) tokens will need to randomize them. Even the best practices and recommendations from are insufficient to thwart this attack.

**Certificate and RSA-Related Attacks**

There have been several practical attacks on TLS when used with RSA certificates (the most common use case). These include [Bleichenbacher98] and [Klima03]. While the Bleichenbacher attack has been mitigated in TLS 1.0, the Klima attack, which relies on a version-check oracle, is only mitigated by TLS 1.1. The use of RSA certificates often involves exploitable timing issues, unless the implementation takes care to explicitly eliminate them. A recent certificate fuzzing tool [Brubaker2014using] uncovered numerous vulnerabilities in different TLS libraries related to certificate validation.

**Theft of RSA Private Keys**

When TLS is used with most non-Diffie-Hellman cipher suites, it is sufficient to obtain the server’s private key in order to decrypt any sessions (past and future) that were initiated with that server. This technique is used, for example, by the popular Wireshark network sniffer to inspect TLS-protected connections. It is known that stolen (or otherwise obtained) private keys have been used as part of large-scale monitoring [RFC7258] of certain servers.
Such attacks can be mitigated by better protecting the private key, e.g., using OS protections or dedicated hardware. Even more effective is the use of cipher suites that offer "forward secrecy", the property where revealing a secret such as a private key does not expose past or future sessions to a passive attacker.

### Further comments on security

Even if the security of the system is not compromised and an attacker or curious individual only sees encrypted application data, it does not guarantee total privacy in the sense that sustained access to this information can still provide them with insight into the communications. For example, web browsing is typically bursty in nature, and would be reflected in the stream of (encrypted) packets. Video streaming on the other hand could be identifiable by a sustained stream of encrypted data on the downlink. In this sense, TLS is not sufficient for completely masking activities between two entities.

## Section B

**_(a) If the pre-master key is DHE, explain how entity authentication is conducted._**

In DHE mode, the server response to the “Client Hello” message includes the server "Certificate" and “ServerKeyExchange” messages. ServerKeyExchange provides the relevant Diffie-Hellman parameters, g, p, and the server public key p_ks. Additionally, the “ServerKeyExchange” message contains a digital signature alongside the details of the signature algorithm (in our case, RSA). This enables the client to perform explicit authentication of the server by verify the information from ServerKeyExchange against the server's certificate [8].

_**(b) If the pre-master key is RSA, explain how the entity authentication is done.**_

In contrast to DHE, during RSA key exchange mode the server omits the ServerKeyExchange message in its response to the client. This means that server authentication is performed implicitly, whereby the client assumes successful authentication after the client and server have established all of their keys.

On the other hand, explicit client authentication is not mandatory in either key exchange mode: the server implicitly authenticates the client once the keys are established between both entities. If the server does wish to conduct explicit client authentication, it requests the client certificate via the "CertificateRequest" message (bundled with the Server Hello, Certificate, ServerKeyExchange messages). When this is the case the client includes "CertificateVerify" when it replies with its Certificate and ClientKeyExchange messages. The CertificateVerify message includes a digital signature computed over the earlier TLS handshake messages, which the server can explicitly validate against the details in the client certificate.

Furthermore, the "Finished" messages implicitly provide additional entity authentication to both parties by transmitting a MAC tag covering the earlier handshake messages (in the case of the server's Finished message, the MAC tag also covers the client's Finished message) [8]. 

**_(c) Comment the advantages and disadvantages in the above two different key sharing processes._**

**DHE (Advantages)**

**I.**	DHE provides perfect forward secrecy to the protocol in that the client and server generate and exchange new public keying material for each new handshake they establish. In this way, even if the current handshake is compromised and an attacker learns the latest keying material from both parties it will reveal nothing about earlier sessions which were secured with different keys. Furthermore, because the DHE keys are fresh, there is no risk of long-term keying material being stolen if the server’s hardware is compromised (this is not the case in DH exchange mode, where the server keeps its keying material in memory).

Lastly DHE key establishment explicitly authenticates the server providing additional assurance to the client.

**DHE (Disadvantages)**

**II.**	The main disadvantage to DHE is the computational overhead required from generating new DH keying material each session and conducting explicit server authentication. In our test implementation the TLS handshake with DHE key establishment took approximately half of a second.

**RSA (Advantages)**

**I.** RSA on the other hand is computationally simpler. Our RSA test took only 5ms to complete the handshake. Note that our RSA key size was only 1024 bits compared with the 4096-bit DH prime, so this quantitative comparison is not entirely fair; however, the underlying fact is true.

**RSA (Disadvantages)**

**II.**	RSA is disadvantaged by not providing perfect forward secrecy: RSA makes use of the long-term cryptographic keys to generate the pre-master secret. If an attacker learns these keys they can derive the master secret and use it compromise the confidentiality of earlier sessions. 

_**(d) Explain how IVs are chosen in both CBC MAC and GCM in SSL/TLS application data protocol, attacks related to those settings, and their countermeasures.**_

Classic CBC MAC uses an all-zero IV [8]; combined with CBC encryption, a major weakness of the system is that predictable IVs could lead to chosen plaintext attacks.

With CBC encryption the most recent block of ciphertext acts as the IV in the encryption of the next chunk of plaintext. If an attacker can predict the IV that will be used to encrypt their chosen plaintext and if they also know the IV that was used for the other plaintext message that they want to guess then the CPA security is compromised. Unfortunately, in this way a divide-and-conquer strategy can be applied to construct a chosen plaintext attack against the system whereby the attacker can gradually recover the entire plaintext one byte at a time [9]. This is the basis for the BEAST, CRIME, and BLEACH attacks described earlier in this report, of which one of the main precautions is to disable compression of the plaintext data.

Due to limitations in the original MAC-then-Enc authentication/encryption mode in SSL/TLS, TLS 1.2 [10] introduced the ability to conduct authenticated encryption with additional data modes such as CCM (Counter with CBC MAC) and GCM (Galois/Counter Mode). Authenticated encryption in these two modes means the application data protocol is utilizing Enc-then-MAC instead.

Unlike classic CBC MAC which uses an all-zero IV, in CCM entities initialize their IVs through the combination of a 32-bit salt (implicit nonce) decided during the handshake and a 64-bit explicit nonce generated uniquely at each sender [11]. The addition of the salt to the IV adds to the difficulty of attacking the search space of nonces. A critical security requirement of CCM is that subsequent nonces under the same key must always be unique. In other words a chosen IV cannot repeat in the nonce of a later message, otherwise the security of the system is put at risk [12]. RFC6655 specifies no scheme for generating the explicit nonces, however suggests that entities may choose to use their session sequence number, which is also 64 bits, as long as it is not re-used.

CCM uses counters similar to GCM and thus suffers from the same safety limitations as GCM if nonces are repeated (described below). Therefore, it is very important that any deployment of TLS with CCM avoids reuse of nonces. 

In GCM the encryption is supplemented with GMAC authentication. Like CCM, IVs in TLS GCM are computed from a 32-bit salt decided during handshake, plus another 64-bit nonce generated by each entity [13]. Similarly, the security of this scheme is conditional on the uniqueness of nonces: if they are reused under the same encryption keys for different messages it compromises the safety of the system. Once again, the RFC suggests that sequence numbers could be used provided that the uniqueness of nonces is guaranteed. 

If a nonce is repeated then the encryption of the nonce which is used to generate the GMAC tag will be the same for two different messages. Then an attacker computing the XOR of these tags may be able to obtain information leading to the leak of the authentication key. Furthermore, since the counters used in the encryption will be repeated, an attacker could compute the XOR of the two cipher streams revealing the underlying plaintext [14].

NIST’s document on GCM also mentions the existence of an attack that could lead to forgeries [15]:

“If n denotes the total number of blocks in the encoding…of the ciphertext and [and additional authenticated data], then there is a method of constructing a “targeted” ciphertext forgery that is expected to succeed with a probability of approximately n/2t [where t is the length of the tag in bits]. Moreover, each successful forgery in this attack 1) increases the probability that subsequent targeted forgeries will succeed, and 2) leaks information about the hash subkey, H. Eventually, H may be compromised entirely [and] the authentication assurance is completely lost.”

Any system deploying TLS with GCM must avoid implementations that risk reuse of nonces. In response to targeted ciphertext forgeries, NIST suggests that any protocol implementing GCM should also devise some scheme to monitor unsuccessful verifications and flag if there are too many.

Lastly any of these systems must always be secure against downgrade attacks which may allow authentication via a cipher suite which meets the lower bound on its security.
 
## Appendix
https://github.com/phoenixtype/ECE_628_project

Details of the server certificate *server.pem* (from OpenSSL). Note the server's public key fields *Modulus, n*, and *Exponent, e*, which the client uses to perform RSA encryption on the *pre-master secret, m*, which it shares with the server *Enc(p<sub>ks</sub>,m) = m<sup>e</sup> (mod n)*.

~~~
openssl x509 -in server.pem -text -noout

Certificate:
    Data:
        Version: 1 (0x0)
        Serial Number: 1 (0x1)
    Signature Algorithm: sha256WithRSAEncryption
        Issuer: C = CA, ST = Ontario, L = Waterloo, O = University of Waterloo, OU = Department of Electrical and Computer Engineering, CN = Andrew Lappalainen, emailAddress = andrew.lappalainen@uwaterloo.ca
        Validity
            Not Before: Mar 22 03:05:58 2019 GMT
            Not After : Apr 21 03:05:58 2019 GMT
        Subject: C = CA, ST = Ontario, L = Waterloo, O = University of Waterloo, OU = Department of Electrical and Computer Engineering, CN = Andrew Lappalainen, emailAddress = andrew.lappalainen@uwaterloo.ca
        Subject Public Key Info:
            Public Key Algorithm: rsaEncryption
                Public-Key: (1024 bit)
                Modulus:
                    00:c5:ab:a3:5b:44:2b:1f:3a:79:8e:12:da:13:ae:
                    86:e1:8b:56:32:0f:2f:a4:8a:75:63:63:5c:7a:89:
                    18:b6:1c:67:e0:a3:97:a2:ce:17:6c:d6:23:75:2e:
                    e9:89:a0:fd:59:e7:b1:44:cb:b2:44:6f:b0:c6:6a:
                    cf:7a:c4:b7:20:fd:fb:32:53:c5:c8:90:41:cb:74:
                    f3:dc:af:9e:59:ab:82:a8:3f:48:f3:ce:48:7b:21:
                    7d:37:44:eb:e4:72:82:5c:38:09:dc:ff:d9:2e:93:
                    b7:a8:28:ed:45:45:8c:20:08:f1:40:d7:91:b0:91:
                    03:0e:c7:55:a9:19:16:92:b9
                Exponent: 65537 (0x10001)
    Signature Algorithm: sha256WithRSAEncryption
         2f:58:32:51:9f:29:02:5c:df:78:4d:36:01:2a:bb:ad:61:d4:
         85:ea:d0:99:be:c7:eb:f8:a3:ac:15:86:a9:2f:b8:ad:9a:e2:
         4a:91:62:45:59:f0:3c:26:94:36:7e:6e:ef:37:97:cd:4a:bd:
         49:22:e3:38:d0:48:91:ed:f7:53:5f:9a:3b:5a:56:05:fc:bc:
         5f:00:2f:67:21:d7:17:94:82:88:f7:f5:2f:9b:5a:23:8b:d8:
         5f:7f:2d:a8:4e:ef:bb:79:ca:67:c1:4d:d5:3a:08:d5:0c:e3:
         e5:ed:82:b4:92:01:f3:1a:10:e8:c5:86:32:4e:a6:63:9e:7a:
         18:7b:a2:48:c5:16:fe:0e:6f:ca:fd:37:92:44:9d:e0:cc:c8:
         1a:11:d1:35:36:30:68:39:12:f5:22:19:91:fe:f5:da:e8:9a:
         ac:5a:b8:74:28:c5:9d:f6:44:a6:c2:c3:9d:2e:c9:66:71:4e:
         25:22:b4:df:0d:3f:e7:3a:ef:b4:5d:32:e3:b8:7e:9b:9e:05:
         be:49:2f:d9:fa:c1:4b:2d:65:0f:b2:27:e8:e7:0e:11:dc:49:
         5c:e8:59:7b:86:e4:5f:97:ec:3b:e7:bb:cb:c4:f3:c1:fb:e6:
         cf:ee:2a:75:00:41:a8:ae:2b:97:09:4d:67:e4:80:89:25:43:
         a9:98:66:66
~~~

## Reference

* NIST Special Publication 800-52 Revision, Guidelines for the Selection, Configuration, and Use of Transport Layer Security (TLS) Implementations, Tim Polk, Kerry McKay, Santosh Chokhani
* http://dx.doi.org/10.6028/NIST.SP.800-52r1

* https://tools.ietf.org/html/rfc7457

* https://en.wikipedia.org/wiki/Galois/Counter_Mode

* https://security.stackexchange.com/questions/184305/why-would-i-ever-use-aes-256-cbc-if-aes-256-gcm-is-more-secure

* https://www.ibm.com/support/knowledgecenter/SSFKSJ_7.1.0/com.ibm.mq.doc/sy10660_.htm

[1] OpenSSL, “OpenSSL Cryptography and SSL/TLS Toolkit,” OpenSSL. [Online]. Available: https://www.openssl.org, [Accessed: March 19, 2019].

[2] J. Boverhof, “Using OpenSSL,” Data Science and Technology – Lawrence Berkeley National Lab. [Online]. Available: https://dst.lbl.gov/~boverhof/openssl_certs.html, [Accessed: March 21, 2019].

[3] E. Barker, " Recommendation for Key Management Part 1: General", 2016, [online] Available: https://nvlpubs.nist.gov/nistpubs/SpecialPublications/NIST.SP.800-57pt1r4.pdf.

[4] E. Barker, and Q. Dang, " Recommendation for Key Management Part 3: Application-Specific Key Management Guidance", 2015, [online] Available: https://nvlpubs.nist.gov/nistpubs/SpecialPublications/NIST.SP.800-57Pt3r1.pdf.

[5] S. Farrell and H. Tschofenig. Pervasive Monitoring Is an Attack. RFC 7258, available at https://tools.ietf.org/html/rfc7258, 2014.

[6] T. Polk, K. McKay, and S. Chokhani, "Guidelines for the Selection Configuration and Use of Transport Layer Security (TLS) Implementations", 2014, [online] Available: http://nvlpubs.nist.gov/nistpubs/SpecialPublications/NIST.SP.800-52r1.pdf.

[7] Y. Sheffer, R. Holz, and P. Saint-Andre. Summarizing Known Attacks on Transport Layer Security (TLS) and Datagram TLS (DTLS). RFC 7457, available at https://tools.ietf.org/html/rfc7457, 2015.

[8] L. Chen and G. Gong, Communication System Security. Boca Raton, FL, USA: CRC Press, 2012

[9] G. Gong, ECE 628: Computer Network Security class notes, Topic 5: Network Security Protocols. 2019.

[10] T. Dierks and E. Rescorla. The Transport Layer Security (TLS) Protocol Version 1.2. RFC 5246, available at https://tools.ietf.org/html/rfc5246, 2008.

[11] D. McGrew and D. Bailey. AES-CCM Cipher Suites for Transport Layer Security (TLS). RFC 6655, available at https://tools.ietf.org/html/rfc6655, 2012.

[12] D. Whiting, R. Housley, and N. Ferguson. Counter with CBC-MAC (CCM). RFC 3610, available at https://tools.ietf.org/html/rfc3610, 2003.

[13] A. Choudhury, D. McGrew, and J. Salowey. AES Galois Counter Mode (GCM) cipher suites for TLS. RFC 5288, available at https://tools.ietf.org/html/rfc5288, 2008.

[14] G. Gong, Communication System Security – Supplementary Materials. Draft. 2019

[15] M. Dworkin, "Recommendation for Block Cipher Modes of Operation: Galois/Counter Mode (GCM) and GMAC", 2007, [online] Available: https://nvlpubs.nist.gov/nistpubs/Legacy/SP/nistspecialpublication800-38d.pdf.

[16] M. Dworkin, "Recommendation for Block Cipher Modes of Operation: The CCM Mode for Authentication and Confidentiality", 2007, [online] Available: https://nvlpubs.nist.gov/nistpubs/Legacy/SP/nistspecialpublication800-38c.pdf.


