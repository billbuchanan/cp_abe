# Using Homomorphic Encryption for CP-ABE
With homomorphic encryption, we can either use symmetric key methods:

<img width="1768" height="785" alt="image" src="https://github.com/user-attachments/assets/118fec07-25aa-46f3-9467-0a892baa4de8" />

or use public key cryptography:

<img width="1727" height="785" alt="image" src="https://github.com/user-attachments/assets/4d84eade-6efe-4761-ae40-c67ac9a93bfc" />

For privacy, it is best to use the public key methods. Overall, we can use BGV/BFV for integer manipulations, CKKS for floating point operations, or  DM(FHEW) and CGGI(TFHE) for Boolean operations. 

## DM (FHEW) and CGGI (TFHE)
The work in the 3rd generation of the method outlined the FHEW scheme [2] that allowed for the refreshing of ciphertexts after every operation. This reduced the bootstrapping time to less than a second. It can be used with the bootstrapping technique proposed by Ducas and Micciancio (DM) [1]. Overall, FHEW uses Boolean gates applied to cipher data bits, and which simplifies the bootstrapping process. An enhancement for DM(FHEW) is to use the CGGI(TFHE) schemes [3]. 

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

<img width="201" height="24" alt="image" src="https://github.com/user-attachments/assets/565cc4a0-60a0-4b86-89e0-f799ae4a043c" />

and which is implemented [here](https://asecuritysite.com/openfhe/openfhe_12cpp_pke). This is z=OR(c,AND(c,a,b),c). A sample run of this is:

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

<img width="201" height="24" alt="image" src="https://github.com/user-attachments/assets/565cc4a0-60a0-4b86-89e0-f799ae4a043c" />

The attributes could then be encrypted with the public key, and then processed to give a result. The associated private key would then decrypt the result to give the output of the policy. A 1 identifies that the policy is successful; otherwise, a 0 gives an unsuccessful result. We could also use BGV to set several bits in a field, and then process with the required logic.

## Other homomorphic examples 
There are other fully homomorphic examples [here](https://asecuritysite.com/openfhe/). Note that these will be slow as they are run on a CPU. For improved performance, we need a GPU as a processor.

# References
[1] Ducas, L., & Micciancio, D. (2015, April). FHEW: bootstrapping homomorphic encryption in less than a second. In Annual international conference on the theory and applications of cryptographic techniques (pp. 617–640). Berlin, Heidelberg: Springer Berlin Heidelberg.

[2] I. Chillotti, N. Gama, M. Georgieva, and M. Izabachene, “Faster fully homomorphic encryption: Bootstrapping in less than 0.1 seconds,” in Advances in Cryptology–ASIACRYPT 2016: 22nd International Conference on the Theory and Application of Cryptology and Information Security, Hanoi, Vietnam, December 4-8, 2016, Proceedings, Part I 22. Springer, 2016, pp. 3–33

[3] Chillotti, N. Gama, M. Georgieva, and M. Izabachène, “Tfhe: fast fully homomorphic encryption over the torus,” Journal of Cryptology, vol. 33, no. 1, pp. 34–91, 2020.

[4] Gama, N., Izabachène, M., Nguyen, P. Q., & Xie, X. (2016). Structural lattice reduction: generalized worst-case to average-case reductions and homomorphic cryptosystems. In Advances in Cryptology–EUROCRYPT 2016: 35th Annual International Conference on the Theory and Applications of Cryptographic Techniques, Vienna, Austria, May 8–12, 2016, Proceedings, Part II 35 (pp. 528–558). Springer Berlin Heidelberg.

[5] Alperin-Sheriff, J., & Peikert, C. (2014). Faster bootstrapping with polynomial error. In Advances in Cryptology–CRYPTO 2014: 34th Annual Cryptology Conference, Santa Barbara, CA, USA, August 17-21, 2014, Proceedings, Part I 34 (pp. 297-314). Springer Berlin Heidelberg.
