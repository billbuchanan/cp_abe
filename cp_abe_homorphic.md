# Using Homomorphic Encryption for MA CP-ABE
With homomorphic encryption, we can use either symmetric key methods:

<img width="1768" height="785" alt="image" src="https://github.com/user-attachments/assets/118fec07-25aa-46f3-9467-0a892baa4de8" />

or public key cryptography:

<img width="1727" height="785" alt="image" src="https://github.com/user-attachments/assets/4d84eade-6efe-4761-ae40-c67ac9a93bfc" />

For privacy, it is best to use the public key methods. Overall, we can use BGV/BFV for integer manipulations, CKKS for floating point operations, or  DM(FHEW) and CGGI(TFHE) for Boolean operations. 

## DM (FHEW) and CGGI (TFHE)
The work in the 3rd generation of Fully Homomorphic Encryption (FHE) outlined the FHEW scheme [2] and that allows for the refreshing of ciphertexts after every operation. This reduced the bootstrapping time to less than a second. It can be used with the bootstrapping technique proposed by Ducas and Micciancio (DM) [1]. Overall, FHEW uses Boolean gates applied to cipher data bits, and which simplifies the bootstrapping process. An enhancement for DM(FHEW) is to use the CGGI(TFHE) schemes [3]. 

Overall, the standard gates that we implement are AND/NAND, OR/NOR, XOR/XNOR, MUX and Majority. The input to the gates are cipher bits. An example of coding with Figure 1 is [here]([https://asecuritysite.com/openfhe/openfhe_09cpp](https://asecuritysite.com/openfhe/openfhe_09cpp_pke)).  For this, we initially generate a key pair for the encryption, and a cipher context:

```
    auto cc = BinFHEContext();
    // We can use TOY, MEDIUM, STD192, and STD256.
    cc.GenerateBinFHEContext(TOY);

    auto sk = cc.KeyGen();

    std::cout << "Generating the bootstrapping keys... public keys" << std::endl;

    // Generate the bootstrapping keys (refresh, switching and public keys)
    cc.BTKeyGen(sk, PUB_ENCRYPT);
```

We can then encrypt with the public key from the key pair:
```
    cc.BTKeyGen(sk, PUB_ENCRYPT);

    auto bit1 = cc.Encrypt(cc.GetPublicKey(), b1);
    auto bit2 = cc.Encrypt(cc.GetPublicKey(), b2);
```

We use a TOY example as it is faster, but less secure. Other modes are MEDIUM, STD192, and STD25, and which give increased security levels. Next, we can encrypt the input bits, and define our circuit using the EvalBinGate() method and AND, OR, NAND, NOR, XOR, and XNOR operations:
```
    auto ctAND1 = cc.EvalBinGate(AND, bit1, bit2);
    auto bit2Not = cc.EvalNOT(bit2);
    auto ctAND2 = cc.EvalBinGate(AND, bit2Not, bit1);
    auto ctResult = cc.EvalBinGate(OR, ctAND1, ctAND2);
```

<img width="2138" height="960" alt="image" src="https://github.com/user-attachments/assets/6ddc6fb6-e92f-4ca8-bfc4-bc180ba11b29" />
Figure 1

The Truth table for this is:

```
b1  b2  (b1.b2)  (b1.NOT(b2)  Z
--------------------------------
0   0   0         0           0
0   1   0         0           0
1   0   0         1           1
1   1   1         0           1

```
The coding for this is [here]([https://asecuritysite.com/openfhe/openfhe_09cpp](https://asecuritysite.com/openfhe/openfhe_09cpp_pke)):

```

#include <openfhe.h>

using namespace lbcrypto;
using namespace std;

#include <iostream>
#include <sstream>
#include <cstdint>

int main(int argc, char *argv[]) {


int64_t b1=0, b2=0;


    if (argc>1) {
    	std::istringstream iss(argv[1]);
    	iss >> b1;
	}

    if (argc>2) {
    	std::istringstream iss(argv[2]);
    	iss >>b2;
	}	

    auto cc = BinFHEContext();

    // We can use TOY, MEDIUM, STD192, and STD256.
    cc.GenerateBinFHEContext(TOY);

    auto sk = cc.KeyGen();

    std::cout << "Creating bootstrapping keys..." << std::endl;

    cc.BTKeyGen(sk);

    std::cout << "Completed key generation." << std::endl;



    auto bit1 = cc.Encrypt(sk, b1);
    auto bit2 = cc.Encrypt(sk, b2);

    auto ctAND1 = cc.EvalBinGate(AND, bit1, bit2);
    auto bit2Not = cc.EvalNOT(bit2);
    auto ctAND2 = cc.EvalBinGate(AND, bit2Not, bit1);
    auto ctResult = cc.EvalBinGate(OR, ctAND1, ctAND2);


    LWEPlaintext result;

    cc.Decrypt(sk, ctResult, &result);

    printf("b1=%d\n",b1);
    printf("b2=%d\n",b2);
    printf("(b1 AND b2) OR ( b1 AND NOT(b2))\n");
    printf("(%d AND %d) OR ( %d AND NOT(%d))=%d\n",b1,b2,b1,b2,result);

    return 0;


}

```
We can have more complex logic operations such as:

<img width="106" height="28" alt="image" src="https://github.com/user-attachments/assets/0e8cad1c-8fe4-47a0-8582-afaeca19ae73" />

and which is implemented [here](https://asecuritysite.com/openfhe/openfhe_12cpp_pke). This is z=OR(c,AND(a,b)). A sample run of this is:

```
A B C | Z
------|--
0 0 0 | 0
0 0 1 | 1
0 1 0 | 0
0 1 1 | 1
1 0 0 | 0
1 0 1 | 1
1 1 0 | 1
1 1 1 | 1
```
## Implementing as CP-ABE
For this, we can use homomorphic encryption to encrypt the attributes, and then process the logical for the policy. For example, we could have a="University: Researcher", b="University: Admin", and c="Industry: Sales", and have a policy of ("university: researcher" and "university: admin") or "industry: sales".  This is the same as:

<img width="106" height="28" alt="image" src="https://github.com/user-attachments/assets/0e8cad1c-8fe4-47a0-8582-afaeca19ae73" />

The attributes could then be encrypted with the public key, and then processed to give a result. The associated private key would then decrypt the result to give the output of the policy. A 1 identifies that the policy is successful; otherwise, a 0 gives an unsuccessful result. We could also use BGV to set several bits in a field, and then process with the required logic.

## Recovering the secret key
The element to be redacted will be encrypted with a unique key that relates to the policy, and shared with authorities.

### XOR key share
One method to recover the encryption key is to use a homomorphic XOR function, and where we simply provide each party with an XOR share, and then get them to encrypt with the required public key:

C_A = Enc(pk,A_xor_share)

C_B = Enc(pk,B_xor_share) 

Enc_Key = XOR(C_A, C_B)

Key = Dec(sk,Enc_Key)

### Shamir shares

Another method is to use threshold encryption to split the decryption process among multiple key shares. With Shamir shares, we have a threshold value (t) for n shares. To recover the data, we can implement an any t-from-n approach. In this case, we have Bob, Alice and Carol, where we lose Bob's share, but can still recover the data. We will use the BFV method for the encryption of integers [here](https://asecuritysite.com/openfhe/openfhe_33cpp):

```
#include "openfhe.h"

using namespace lbcrypto;

#include <iomanip>
#include <iostream>
using namespace std;

std::string ReadAndRemoveFirstTokenFromString (const char &separator, std::string& line) // faster than stringstream, at least for reading first element
 {
     auto found=line.find(separator);
     if (found==std::string::npos)
        {   string hold=line;
            line.clear();
            return hold;
        }
     else
     {
         std::string out=line.substr(0,found);
         line=line.substr(found+1,line.size());
         while (line[0]==' ') line=line.substr(1,line.size());
         if (out=="") out="-999999";
         return out;
     }
 }
vector<int64_t> split(string a)
{

   std::vector <int64_t> number;
   while(a.size()>0)
    {
     string num=ReadAndRemoveFirstTokenFromString(' ', a);
     if ((num=="\0") || (num.empty())) number.emplace_back(-999999.0);
     else number.emplace_back(stoi(num));
     }
   return number;
}


int main(int argc, char* argv[]) {


    int i=10;
    int modulusbits=12;
      int plaintextbits= 5;

    if (argc>1) {
    	std::istringstream iss(argv[1]);
    	iss >> modulusbits;
      
	}


        auto Slots=32;
        auto sharing="shamir";
         int BATCH = 16;

        string s1="10 11 12";
        string s2="20 21 33";
        string s3="30 40 51";


    if (argc>1) {
    	s1= (argv[1]);

	}

    if (argc>1) {
    	s2= (argv[1]);

	}

    if (argc>1) {
    	s3= (argv[1]);

	}
        

    CCParams<CryptoContextBFVRNS> parameters;
    parameters.SetPlaintextModulus(65537);
    parameters.SetMultiplicativeDepth(20);
    parameters.SetSecurityLevel(lbcrypto::HEStd_NotSet);
    parameters.SetRingDim(1 << 7);


    CryptoContext<DCRTPoly> cc = GenCryptoContext(parameters);
    cc->Enable(PKE);
    cc->Enable(KEYSWITCH);
    cc->Enable(LEVELEDSHE);
    cc->Enable(ADVANCEDSHE);
    cc->Enable(MULTIPARTY);
    


        const usint N = 3;  // number of parties
        const usint THRESH = 2;

        //  Key Generation Operation

        // Round 1 (party Bob)
        KeyPair<DCRTPoly> kp_Bob = cc->KeyGen();
        auto kp_Bobsmap          = cc->ShareKeys(kp_Bob.secretKey, N, THRESH, 1,"shamir");

        // Generate evalmult key part for Bob
        auto evalMultKey = cc->KeySwitchGen(kp_Bob.secretKey, kp_Bob.secretKey);

        // Generate evalsum key part for Bob
        cc->EvalSumKeyGen(kp_Bob.secretKey);
        auto evalSumKeys =
            std::make_shared<std::map<usint, EvalKey<DCRTPoly>>>(cc->GetEvalSumKeyMap(kp_Bob.secretKey->GetKeyTag()));

        // Round 2 (Alice)
        KeyPair<DCRTPoly> kp_Alice = cc->MultipartyKeyGen(kp_Bob.publicKey);

        auto kp_Alicesmap       = cc->ShareKeys(kp_Alice.secretKey, N, THRESH, 2, "shamir");
        auto evalMultKey2  = cc->MultiKeySwitchGen(kp_Alice.secretKey, kp_Alice.secretKey, evalMultKey);
        auto evalMultAB    = cc->MultiAddEvalKeys(evalMultKey, evalMultKey2, kp_Alice.publicKey->GetKeyTag());
        auto evalSumKeysB  = cc->MultiEvalSumKeyGen(kp_Alice.secretKey, evalSumKeys, kp_Alice.publicKey->GetKeyTag());
        auto evalSumKeysAB = cc->MultiAddEvalSumKeys(evalSumKeys, evalSumKeysB, kp_Alice.publicKey->GetKeyTag());

        KeyPair<DCRTPoly> kp_Carol = cc->MultipartyKeyGen(kp_Alice.publicKey);

        auto kp_Carolsmap         = cc->ShareKeys(kp_Carol.secretKey, N, THRESH, 3, "shamir");
        auto evalMultKey3    = cc->MultiKeySwitchGen(kp_Carol.secretKey, kp_Carol.secretKey, evalMultAB);
        auto evalMultABC     = cc->MultiAddEvalKeys(evalMultAB, evalMultKey3, kp_Carol.publicKey->GetKeyTag());
        auto evalMultCABC    = cc->MultiMultEvalKey(kp_Carol.secretKey, evalMultABC, kp_Carol.publicKey->GetKeyTag());
        auto evalSumKeysC    = cc->MultiEvalSumKeyGen(kp_Carol.secretKey, evalSumKeysB, kp_Carol.publicKey->GetKeyTag());
        auto evalSumKeysJoin = cc->MultiAddEvalSumKeys(evalSumKeysC, evalSumKeysAB, kp_Carol.publicKey->GetKeyTag());

        cc->InsertEvalSumKey(evalSumKeysJoin);

        auto evalMultBABC  = cc->MultiMultEvalKey(kp_Alice.secretKey, evalMultABC, kp_Carol.publicKey->GetKeyTag());
        auto evalMultBCABC = cc->MultiAddEvalMultKeys(evalMultCABC, evalMultBABC, evalMultCABC->GetKeyTag());
        auto evalMultAABC  = cc->MultiMultEvalKey(kp_Bob.secretKey, evalMultABC, kp_Carol.publicKey->GetKeyTag());
        auto evalMultFinal = cc->MultiAddEvalMultKeys(evalMultAABC, evalMultBCABC, evalMultAABC->GetKeyTag());

        cc->InsertEvalMultKey({evalMultFinal});

      // Data encoding

        std::vector<int64_t> vector1 = split(s1);
        std::vector<int64_t> vector2 = split(s2);
        std::vector<int64_t> vector3 = split(s3);

        // Expected results
        size_t encodedLength = vector1.size();
        std::vector<int64_t> sumInput(encodedLength);
        std::vector<int64_t> multInput(encodedLength);


        for (size_t i = 0; i < encodedLength; i++) {
            sumInput[i]  = vector1[i] + vector2[i] + vector3[i];
            multInput[i] = vector1[i] * vector3[i];
        }
        ///////////////////////


        Plaintext plaintext1;
        Plaintext plaintext2;
        Plaintext plaintext3;
        Plaintext plaintextevaladd;
        Plaintext plaintextevalmult;


            plaintext1 = cc->MakePackedPlaintext((vector1));
            plaintext2 = cc->MakePackedPlaintext((vector2));
            plaintext3 = cc->MakePackedPlaintext((vector3));
            plaintextevaladd = cc->MakePackedPlaintext((sumInput));
            plaintextevalmult = cc->MakePackedPlaintext((multInput));

       /// Encrypt plaintext


        Ciphertext<DCRTPoly> ciphertext1 = cc->Encrypt(kp_Carol.publicKey, plaintext1);
        Ciphertext<DCRTPoly> ciphertext2 = cc->Encrypt(kp_Carol.publicKey, plaintext2);
        Ciphertext<DCRTPoly> ciphertext3 = cc->Encrypt(kp_Carol.publicKey, plaintext3);

        /// Homomorphic operations

        Ciphertext<DCRTPoly> ciphertextAdd12  = cc->EvalAdd(ciphertext1, ciphertext2);
        Ciphertext<DCRTPoly> ciphertextAdd123 = cc->EvalAdd(ciphertextAdd12, ciphertext3);

        auto ciphertextMult    = cc->EvalMult(ciphertext1, ciphertext3);
        auto ciphertextEvalSum = cc->EvalSum(ciphertext3, BATCH);

       // Decrypt after homomorphic

        // Aborts - recovering Bob secret key from the shares assuming Bob dropped out
        PrivateKey<DCRTPoly> kp_Bob_recovered_sk = std::make_shared<PrivateKeyImpl<DCRTPoly>>(cc);
        cc->RecoverSharedKey(kp_Bob_recovered_sk, kp_Bobsmap, N, THRESH, sharing);

        // Distributed decryption

        // partial decryption by Bob
        auto ciphertextPartial1 = cc->MultipartyDecryptLead({ciphertextAdd123}, kp_Bob_recovered_sk);

        // partial decryption by Alice
        auto ciphertextPartial2 = cc->MultipartyDecryptMain({ciphertextAdd123}, kp_Alice.secretKey);

        // partial decryption by Carol
        auto ciphertextPartial3 = cc->MultipartyDecryptMain({ciphertextAdd123}, kp_Carol.secretKey);

        std::vector<Ciphertext<DCRTPoly>> partialCiphertextVec;
        partialCiphertextVec.push_back(ciphertextPartial1[0]);
        partialCiphertextVec.push_back(ciphertextPartial2[0]);
        partialCiphertextVec.push_back(ciphertextPartial3[0]);

        // Two partial decryptions are combined
        Plaintext plaintextMultipartyNew;
        cc->MultipartyDecryptFusion(partialCiphertextVec, &plaintextMultipartyNew);

        plaintextMultipartyNew->SetLength(plaintext1->GetLength());

        Plaintext plaintextMultipartyMult;
        ciphertextPartial1 = cc->MultipartyDecryptLead({ciphertextMult}, kp_Bob_recovered_sk);
        ciphertextPartial2 = cc->MultipartyDecryptMain({ciphertextMult}, kp_Alice.secretKey);
        ciphertextPartial3 = cc->MultipartyDecryptMain({ciphertextMult}, kp_Carol.secretKey);

        std::vector<Ciphertext<DCRTPoly>> partialCiphertextVecMult;
        partialCiphertextVecMult.push_back(ciphertextPartial1[0]);
        partialCiphertextVecMult.push_back(ciphertextPartial2[0]);
        partialCiphertextVecMult.push_back(ciphertextPartial3[0]);

        cc->MultipartyDecryptFusion(partialCiphertextVecMult, &plaintextMultipartyMult);

        plaintextMultipartyMult->SetLength(plaintext1->GetLength());


        std::cout <<  "Multiparty computation" << std::endl;
        std::cout << "Vector 1: " << vector1 << std::endl;
        std::cout << "Vector 2: " << vector2 << std::endl;
        std::cout << "Vector 3: " << vector3 << std::endl;

         std::cout <<   "\nMultiparty: addition" << std::endl;
        std::cout << "Expected: " << plaintextevaladd->GetPackedValue() << std::endl;
           std::cout << "Multiparty: " << plaintextMultipartyNew->GetPackedValue() << std::endl;     

        std::cout << "\nMultiparty: multiplication"  << std::endl;
        std::cout << "Expected: " << plaintextevalmult->GetPackedValue() << std::endl;
           std::cout << "Multiparty: " << plaintextMultipartyMult->GetPackedValue() << std::endl;     



}

```

### Transferring to the client
If we do not want to use a trusted enclave, we can use collective public-key switching to transfer the encrypted result to that recipient's public key.

<img width="1046" height="699" alt="image" src="https://github.com/user-attachments/assets/7d14725d-d97b-4bfe-ad70-edb061ec3da5" />



## Other homomorphic examples 
There are other fully homomorphic examples [here](https://asecuritysite.com/openfhe/). Note that these will be slow as they are run on a CPU. For improved performance, we need a GPU as a processor.

# References
[1] Ducas, L., & Micciancio, D. (2015, April). FHEW: bootstrapping homomorphic encryption in less than a second. In Annual international conference on the theory and applications of cryptographic techniques (pp. 617–640). Berlin, Heidelberg: Springer Berlin Heidelberg.

[2] I. Chillotti, N. Gama, M. Georgieva, and M. Izabachene, “Faster fully homomorphic encryption: Bootstrapping in less than 0.1 seconds,” in Advances in Cryptology–ASIACRYPT 2016: 22nd International Conference on the Theory and Application of Cryptology and Information Security, Hanoi, Vietnam, December 4-8, 2016, Proceedings, Part I 22. Springer, 2016, pp. 3–33

[3] Chillotti, N. Gama, M. Georgieva, and M. Izabachène, “Tfhe: fast fully homomorphic encryption over the torus,” Journal of Cryptology, vol. 33, no. 1, pp. 34–91, 2020.

[4] Gama, N., Izabachène, M., Nguyen, P. Q., & Xie, X. (2016). Structural lattice reduction: generalized worst-case to average-case reductions and homomorphic cryptosystems. In Advances in Cryptology–EUROCRYPT 2016: 35th Annual International Conference on the Theory and Applications of Cryptographic Techniques, Vienna, Austria, May 8–12, 2016, Proceedings, Part II 35 (pp. 528–558). Springer Berlin Heidelberg.

[5] Alperin-Sheriff, J., & Peikert, C. (2014). Faster bootstrapping with polynomial error. In Advances in Cryptology–CRYPTO 2014: 34th Annual Cryptology Conference, Santa Barbara, CA, USA, August 17-21, 2014, Proceedings, Part I 34 (pp. 297-314). Springer Berlin Heidelberg.
