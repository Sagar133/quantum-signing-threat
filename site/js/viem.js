// One place to pin the viem version. GitHub Pages serves plain files, so there is no bundler:
// every module imports viem from here.
export * from 'https://esm.sh/viem@2.58.13';
export { mainnet, sepolia, base, optimism, arbitrum, foundry } from 'https://esm.sh/viem@2.58.13/chains';
export { hashAuthorization, publicKeyToAddress } from 'https://esm.sh/viem@2.58.13/utils';
