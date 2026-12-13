using ICSharpCode.Decompiler;
using ICSharpCode.Decompiler.CSharp;
using ICSharpCode.Decompiler.Metadata;
using System.Text;
using System.Reflection.Metadata;
using System.Reflection.PortableExecutable;

// Only metadata from the in-memory input. Never resolve dependencies beside the sample.
sealed class NoResolver : IAssemblyResolver {
    public MetadataFile Resolve(IAssemblyReference reference) => null;
    public MetadataFile ResolveModule(MetadataFile mainModule, string name) => null;
    public Task<MetadataFile> ResolveAsync(IAssemblyReference reference) => Task.FromResult<MetadataFile>(null);
    public Task<MetadataFile> ResolveModuleAsync(MetadataFile mainModule, string name) => Task.FromResult<MetadataFile>(null);
}
class Program {
    static void Main(string[] args) {
        Console.OutputEncoding = new UTF8Encoding(false);
        using var module = new PEFile("input.dll", File.OpenRead(args[0]), PEStreamOptions.PrefetchEntireImage);
        var settings = new DecompilerSettings { ThrowOnAssemblyResolveErrors = false };
        var dec = new CSharpDecompiler(module, new NoResolver(), settings);
        int size=0;
        foreach(var handle in module.Metadata.TypeDefinitions) {
            var def=module.Metadata.GetTypeDefinition(handle);
            if(def.IsNested || module.Metadata.GetString(def.Name)=="<Module>") continue;
            try {
                string code=dec.DecompileTypesAsString(new [] { handle });
                if(size+code.Length>2000000){Console.WriteLine("// Output limit reached"); break;}
                Console.WriteLine(code);
                size+=code.Length;
            } catch(Exception) {Console.WriteLine("// Could not recover this type");}
        }
    }
}
